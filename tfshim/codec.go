package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strings"

	"github.com/fheinonen/substate/tfshim/internal/tfplugin5"
	"github.com/fheinonen/substate/tfshim/internal/tfplugin6"
	"github.com/zclconf/go-cty/cty"
	ctymsgpack "github.com/zclconf/go-cty/cty/msgpack"
)

// UnknownSentinelKey is the JSON object key representing a Terraform unknown value:
// {"$unknown": true}
const UnknownSentinelKey = "$unknown"

// UnifiedSchema captures both the cty.Type and attribute metadata (computed/optional/required)
// needed to encode/decode DynamicValue MessagePack payloads and compute ProposedNewState
// uniformly across tfprotov5 and tfprotov6.
type UnifiedSchema struct {
	Version int64
	Type    cty.Type
	Block   *UnifiedBlock
}

type UnifiedBlock struct {
	Attributes map[string]*UnifiedAttr
	Blocks     map[string]*UnifiedNestedBlock
}

type UnifiedAttr struct {
	Name       string
	Type       cty.Type
	Required   bool
	Optional   bool
	Computed   bool
	Sensitive  bool
	NestedMode NestingMode
	NestedObj  *UnifiedBlock
}

type NestingMode int

const (
	NestingNone NestingMode = iota
	NestingSingle
	NestingList
	NestingSet
	NestingMap
	NestingGroup
)

type UnifiedNestedBlock struct {
	TypeName string
	Mode     NestingMode
	Block    *UnifiedBlock
}

// collectSensitivePaths returns sorted dot-delimited attribute paths marked Sensitive in the
// provider schema so the planner and CLI can mask secrets automatically.
func collectSensitivePaths(block *UnifiedBlock) []string {
	if block == nil {
		return nil
	}
	var out []string
	var walk func(b *UnifiedBlock, prefix string)
	walk = func(b *UnifiedBlock, prefix string) {
		if b == nil {
			return
		}
		for name, attr := range b.Attributes {
			p := name
			if prefix != "" {
				p = prefix + "." + name
			}
			if attr.Sensitive {
				out = append(out, p)
			}
			if attr.NestedObj != nil {
				walk(attr.NestedObj, p)
			}
		}
		for name, nb := range b.Blocks {
			p := name
			if prefix != "" {
				p = prefix + "." + name
			}
			if nb.Block != nil {
				walk(nb.Block, p)
			}
		}
	}
	walk(block, "")
	sort.Strings(out)
	return out
}

func schemaFromV5(s *tfplugin5.Schema) (*UnifiedSchema, error) {
	if s == nil || s.Block == nil {
		return &UnifiedSchema{
			Version: 0,
			Type:    cty.EmptyObject,
			Block:   &UnifiedBlock{Attributes: map[string]*UnifiedAttr{}, Blocks: map[string]*UnifiedNestedBlock{}},
		}, nil
	}
	ub, ty, err := blockFromV5(s.Block)
	if err != nil {
		return nil, err
	}
	return &UnifiedSchema{
		Version: s.Version,
		Type:    ty,
		Block:   ub,
	}, nil
}

func blockFromV5(b *tfplugin5.Schema_Block) (*UnifiedBlock, cty.Type, error) {
	ub := &UnifiedBlock{
		Attributes: make(map[string]*UnifiedAttr, len(b.Attributes)),
		Blocks:     make(map[string]*UnifiedNestedBlock, len(b.BlockTypes)),
	}
	attrTypes := make(map[string]cty.Type, len(b.Attributes)+len(b.BlockTypes))

	for _, a := range b.Attributes {
		ty, err := decodeCtyType(a.Type)
		if err != nil {
			return nil, cty.NilType, fmt.Errorf("v5 attr %q type: %w", a.Name, err)
		}
		ub.Attributes[a.Name] = &UnifiedAttr{
			Name:      a.Name,
			Type:      ty,
			Required:  a.Required,
			Optional:  a.Optional,
			Computed:  a.Computed,
			Sensitive: a.Sensitive,
		}
		attrTypes[a.Name] = ty
	}

	for _, nb := range b.BlockTypes {
		childBlock, childTy, err := blockFromV5(nb.Block)
		if err != nil {
			return nil, cty.NilType, fmt.Errorf("v5 block %q: %w", nb.TypeName, err)
		}
		mode := NestingSingle
		var wrappedTy cty.Type
		switch nb.Nesting {
		case tfplugin5.Schema_NestedBlock_SINGLE:
			mode = NestingSingle
			wrappedTy = childTy
		case tfplugin5.Schema_NestedBlock_GROUP:
			mode = NestingGroup
			wrappedTy = childTy
		case tfplugin5.Schema_NestedBlock_LIST:
			mode = NestingList
			wrappedTy = cty.List(childTy)
		case tfplugin5.Schema_NestedBlock_SET:
			mode = NestingSet
			wrappedTy = cty.Set(childTy)
		case tfplugin5.Schema_NestedBlock_MAP:
			mode = NestingMap
			wrappedTy = cty.Map(childTy)
		default:
			mode = NestingSingle
			wrappedTy = childTy
		}
		ub.Blocks[nb.TypeName] = &UnifiedNestedBlock{
			TypeName: nb.TypeName,
			Mode:     mode,
			Block:    childBlock,
		}
		attrTypes[nb.TypeName] = wrappedTy
	}

	return ub, cty.Object(attrTypes), nil
}

func schemaFromV6(s *tfplugin6.Schema) (*UnifiedSchema, error) {
	if s == nil || s.Block == nil {
		return &UnifiedSchema{
			Version: 0,
			Type:    cty.EmptyObject,
			Block:   &UnifiedBlock{Attributes: map[string]*UnifiedAttr{}, Blocks: map[string]*UnifiedNestedBlock{}},
		}, nil
	}
	ub, ty, err := blockFromV6(s.Block)
	if err != nil {
		return nil, err
	}
	return &UnifiedSchema{
		Version: s.Version,
		Type:    ty,
		Block:   ub,
	}, nil
}

func blockFromV6(b *tfplugin6.Schema_Block) (*UnifiedBlock, cty.Type, error) {
	ub := &UnifiedBlock{
		Attributes: make(map[string]*UnifiedAttr, len(b.Attributes)),
		Blocks:     make(map[string]*UnifiedNestedBlock, len(b.BlockTypes)),
	}
	attrTypes := make(map[string]cty.Type, len(b.Attributes)+len(b.BlockTypes))

	for _, a := range b.Attributes {
		ua, ty, err := attrFromV6(a)
		if err != nil {
			return nil, cty.NilType, fmt.Errorf("v6 attr %q: %w", a.Name, err)
		}
		ub.Attributes[a.Name] = ua
		attrTypes[a.Name] = ty
	}

	for _, nb := range b.BlockTypes {
		childBlock, childTy, err := blockFromV6(nb.Block)
		if err != nil {
			return nil, cty.NilType, fmt.Errorf("v6 block %q: %w", nb.TypeName, err)
		}
		mode := NestingSingle
		var wrappedTy cty.Type
		switch nb.Nesting {
		case tfplugin6.Schema_NestedBlock_SINGLE:
			mode = NestingSingle
			wrappedTy = childTy
		case tfplugin6.Schema_NestedBlock_GROUP:
			mode = NestingGroup
			wrappedTy = childTy
		case tfplugin6.Schema_NestedBlock_LIST:
			mode = NestingList
			wrappedTy = cty.List(childTy)
		case tfplugin6.Schema_NestedBlock_SET:
			mode = NestingSet
			wrappedTy = cty.Set(childTy)
		case tfplugin6.Schema_NestedBlock_MAP:
			mode = NestingMap
			wrappedTy = cty.Map(childTy)
		default:
			mode = NestingSingle
			wrappedTy = childTy
		}
		ub.Blocks[nb.TypeName] = &UnifiedNestedBlock{
			TypeName: nb.TypeName,
			Mode:     mode,
			Block:    childBlock,
		}
		attrTypes[nb.TypeName] = wrappedTy
	}

	return ub, cty.Object(attrTypes), nil
}

func attrFromV6(a *tfplugin6.Schema_Attribute) (*UnifiedAttr, cty.Type, error) {
	if a.NestedType != nil {
		nestedBlock, objTy, err := nestedObjFromV6(a.NestedType)
		if err != nil {
			return nil, cty.NilType, err
		}
		mode := NestingSingle
		var ty cty.Type
		switch a.NestedType.Nesting {
		case tfplugin6.Schema_Object_SINGLE:
			mode = NestingSingle
			ty = objTy
		case tfplugin6.Schema_Object_LIST:
			mode = NestingList
			ty = cty.List(objTy)
		case tfplugin6.Schema_Object_SET:
			mode = NestingSet
			ty = cty.Set(objTy)
		case tfplugin6.Schema_Object_MAP:
			mode = NestingMap
			ty = cty.Map(objTy)
		default:
			mode = NestingSingle
			ty = objTy
		}
		return &UnifiedAttr{
			Name:       a.Name,
			Type:       ty,
			Required:   a.Required,
			Optional:   a.Optional,
			Computed:   a.Computed,
			Sensitive:  a.Sensitive,
			NestedMode: mode,
			NestedObj:  nestedBlock,
		}, ty, nil
	}

	ty, err := decodeCtyType(a.Type)
	if err != nil {
		return nil, cty.NilType, err
	}
	return &UnifiedAttr{
		Name:      a.Name,
		Type:      ty,
		Required:  a.Required,
		Optional:  a.Optional,
		Computed:  a.Computed,
		Sensitive: a.Sensitive,
	}, ty, nil
}

func nestedObjFromV6(o *tfplugin6.Schema_Object) (*UnifiedBlock, cty.Type, error) {
	ub := &UnifiedBlock{
		Attributes: make(map[string]*UnifiedAttr, len(o.Attributes)),
		Blocks:     map[string]*UnifiedNestedBlock{},
	}
	attrTypes := make(map[string]cty.Type, len(o.Attributes))
	for _, a := range o.Attributes {
		ua, ty, err := attrFromV6(a)
		if err != nil {
			return nil, cty.NilType, err
		}
		ub.Attributes[a.Name] = ua
		attrTypes[a.Name] = ty
	}
	return ub, cty.Object(attrTypes), nil
}

func identitySchemaFromV5(s *tfplugin5.ResourceIdentitySchema) (*UnifiedSchema, error) {
	if s == nil {
		return nil, nil
	}
	ub := &UnifiedBlock{
		Attributes: make(map[string]*UnifiedAttr, len(s.IdentityAttributes)),
		Blocks:     map[string]*UnifiedNestedBlock{},
	}
	attrTypes := make(map[string]cty.Type, len(s.IdentityAttributes))
	for _, a := range s.IdentityAttributes {
		ty, err := decodeCtyType(a.Type)
		if err != nil {
			return nil, err
		}
		ub.Attributes[a.Name] = &UnifiedAttr{
			Name:     a.Name,
			Type:     ty,
			Required: a.RequiredForImport,
			Optional: a.OptionalForImport,
		}
		attrTypes[a.Name] = ty
	}
	return &UnifiedSchema{Version: s.Version, Type: cty.Object(attrTypes), Block: ub}, nil
}

func identitySchemaFromV6(s *tfplugin6.ResourceIdentitySchema) (*UnifiedSchema, error) {
	if s == nil {
		return nil, nil
	}
	ub := &UnifiedBlock{
		Attributes: make(map[string]*UnifiedAttr, len(s.IdentityAttributes)),
		Blocks:     map[string]*UnifiedNestedBlock{},
	}
	attrTypes := make(map[string]cty.Type, len(s.IdentityAttributes))
	for _, a := range s.IdentityAttributes {
		ty, err := decodeCtyType(a.Type)
		if err != nil {
			return nil, err
		}
		ub.Attributes[a.Name] = &UnifiedAttr{
			Name:     a.Name,
			Type:     ty,
			Required: a.RequiredForImport,
			Optional: a.OptionalForImport,
		}
		attrTypes[a.Name] = ty
	}
	return &UnifiedSchema{Version: s.Version, Type: cty.Object(attrTypes), Block: ub}, nil
}

func decodeCtyType(raw []byte) (cty.Type, error) {
	if len(raw) == 0 {
		return cty.DynamicPseudoType, nil
	}
	var ty cty.Type
	if err := ty.UnmarshalJSON(raw); err != nil {
		return cty.NilType, err
	}
	return ty, nil
}

// IsUnknownSentinel returns true if v is a JSON object of the form {"$unknown": true}.
func IsUnknownSentinel(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	u, exists := m[UnknownSentinelKey]
	if !exists {
		return false
	}
	b, ok := u.(bool)
	return ok && b
}

// JSONToCty converts a decoded JSON value (from json.Decoder with UseNumber) into a
// schema-typed cty.Value, translating {"$unknown": true} into cty.UnknownVal(ty).
func JSONToCty(raw any, ty cty.Type) (cty.Value, error) {
	if IsUnknownSentinel(raw) {
		return cty.UnknownVal(ty), nil
	}
	if raw == nil {
		return cty.NullVal(ty), nil
	}
	if ty == cty.DynamicPseudoType {
		return inferDynamicCty(raw)
	}

	switch {
	case ty == cty.String:
		switch v := raw.(type) {
		case string:
			return cty.StringVal(v), nil
		case json.Number:
			return cty.StringVal(v.String()), nil
		case bool:
			if v {
				return cty.StringVal("true"), nil
			}
			return cty.StringVal("false"), nil
		default:
			return cty.NilVal, fmt.Errorf("expected string, got %T", raw)
		}

	case ty == cty.Bool:
		switch v := raw.(type) {
		case bool:
			return cty.BoolVal(v), nil
		case string:
			if v == "true" {
				return cty.True, nil
			}
			if v == "false" {
				return cty.False, nil
			}
			return cty.NilVal, fmt.Errorf("expected bool, got string %q", v)
		default:
			return cty.NilVal, fmt.Errorf("expected bool, got %T", raw)
		}

	case ty == cty.Number:
		switch v := raw.(type) {
		case json.Number:
			nv, err := cty.ParseNumberVal(v.String())
			if err != nil {
				return cty.NilVal, fmt.Errorf("invalid number %q: %w", v.String(), err)
			}
			return nv, nil
		case float64:
			return cty.NumberFloatVal(v), nil
		case int:
			return cty.NumberIntVal(int64(v)), nil
		case int64:
			return cty.NumberIntVal(v), nil
		case string:
			nv, err := cty.ParseNumberVal(v)
			if err != nil {
				return cty.NilVal, fmt.Errorf("invalid number string %q: %w", v, err)
			}
			return nv, nil
		default:
			return cty.NilVal, fmt.Errorf("expected number, got %T", raw)
		}

	case ty.IsListType():
		arr, ok := raw.([]any)
		if !ok {
			return cty.NilVal, fmt.Errorf("expected array for list, got %T", raw)
		}
		elemTy := ty.ElementType()
		if len(arr) == 0 {
			return cty.ListValEmpty(elemTy), nil
		}
		vals := make([]cty.Value, len(arr))
		for i, item := range arr {
			cv, err := JSONToCty(item, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("list[%d]: %w", i, err)
			}
			vals[i] = cv
		}
		return cty.ListVal(vals), nil

	case ty.IsSetType():
		arr, ok := raw.([]any)
		if !ok {
			return cty.NilVal, fmt.Errorf("expected array for set, got %T", raw)
		}
		elemTy := ty.ElementType()
		if len(arr) == 0 {
			return cty.SetValEmpty(elemTy), nil
		}
		vals := make([]cty.Value, len(arr))
		for i, item := range arr {
			cv, err := JSONToCty(item, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("set[%d]: %w", i, err)
			}
			vals[i] = cv
		}
		return cty.SetVal(vals), nil

	case ty.IsTupleType():
		arr, ok := raw.([]any)
		if !ok {
			return cty.NilVal, fmt.Errorf("expected array for tuple, got %T", raw)
		}
		elemTypes := ty.TupleElementTypes()
		if len(arr) != len(elemTypes) {
			return cty.NilVal, fmt.Errorf("tuple length mismatch: got %d, want %d", len(arr), len(elemTypes))
		}
		vals := make([]cty.Value, len(arr))
		for i, item := range arr {
			cv, err := JSONToCty(item, elemTypes[i])
			if err != nil {
				return cty.NilVal, fmt.Errorf("tuple[%d]: %w", i, err)
			}
			vals[i] = cv
		}
		return cty.TupleVal(vals), nil

	case ty.IsMapType():
		obj, ok := raw.(map[string]any)
		if !ok {
			return cty.NilVal, fmt.Errorf("expected object for map, got %T", raw)
		}
		elemTy := ty.ElementType()
		if len(obj) == 0 {
			return cty.MapValEmpty(elemTy), nil
		}
		vals := make(map[string]cty.Value, len(obj))
		for k, v := range obj {
			cv, err := JSONToCty(v, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("map[%q]: %w", k, err)
			}
			vals[k] = cv
		}
		return cty.MapVal(vals), nil

	case ty.IsObjectType():
		obj, ok := raw.(map[string]any)
		if !ok {
			if arr, isArr := raw.([]any); isArr && len(arr) == 1 {
				obj, ok = arr[0].(map[string]any)
			}
		}
		if !ok {
			return cty.NilVal, fmt.Errorf("expected object, got %T", raw)
		}
		attrTypes := ty.AttributeTypes()
		vals := make(map[string]cty.Value, len(attrTypes))
		for name, attrTy := range attrTypes {
			v, present := obj[name]
			if !present || v == nil {
				vals[name] = cty.NullVal(attrTy)
				continue
			}
			cv, err := JSONToCty(v, attrTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("attr %q: %w", name, err)
			}
			vals[name] = cv
		}
		return cty.ObjectVal(vals), nil
	}

	return cty.NilVal, fmt.Errorf("unsupported cty type: %s", ty.FriendlyName())
}

func inferDynamicCty(raw any) (cty.Value, error) {
	if IsUnknownSentinel(raw) {
		return cty.DynamicVal, nil
	}
	if raw == nil {
		return cty.NullVal(cty.DynamicPseudoType), nil
	}
	switch v := raw.(type) {
	case string:
		return cty.StringVal(v), nil
	case bool:
		return cty.BoolVal(v), nil
	case json.Number:
		return cty.ParseNumberVal(v.String())
	case float64:
		return cty.NumberFloatVal(v), nil
	case []any:
		vals := make([]cty.Value, len(v))
		for i, item := range v {
			cv, err := inferDynamicCty(item)
			if err != nil {
				return cty.NilVal, err
			}
			vals[i] = cv
		}
		return cty.TupleVal(vals), nil
	case map[string]any:
		vals := make(map[string]cty.Value, len(v))
		for k, item := range v {
			cv, err := inferDynamicCty(item)
			if err != nil {
				return cty.NilVal, err
			}
			vals[k] = cv
		}
		return cty.ObjectVal(vals), nil
	default:
		return cty.NilVal, fmt.Errorf("unsupported dynamic JSON value %T", raw)
	}
}

// CtyToJSON converts a cty.Value into JSON-serializable Go values, representing
// any unknown value as {"$unknown": true}.
func CtyToJSON(val cty.Value) any {
	if val == cty.NilVal {
		return nil
	}
	if !val.IsKnown() {
		return map[string]any{UnknownSentinelKey: true}
	}
	if val.IsNull() {
		return nil
	}
	ty := val.Type()
	switch {
	case ty == cty.String:
		return val.AsString()
	case ty == cty.Bool:
		return val.True()
	case ty == cty.Number:
		bf := val.AsBigFloat()
		if bf.IsInt() {
			if iv, acc := bf.Int64(); acc == big.Exact {
				return iv
			}
		}
		f, _ := bf.Float64()
		return f
	case ty.IsListType() || ty.IsSetType() || ty.IsTupleType():
		it := val.ElementIterator()
		out := make([]any, 0, val.LengthInt())
		for it.Next() {
			_, ev := it.Element()
			out = append(out, CtyToJSON(ev))
		}
		return out
	case ty.IsMapType() || ty.IsObjectType():
		it := val.ElementIterator()
		out := make(map[string]any, val.LengthInt())
		for it.Next() {
			ek, ev := it.Element()
			out[ek.AsString()] = CtyToJSON(ev)
		}
		return out
	default:
		return nil
	}
}

func EncodeMsgPack(raw any, ty cty.Type) ([]byte, error) {
	cv, err := JSONToCty(raw, ty)
	if err != nil {
		return nil, err
	}
	return ctymsgpack.Marshal(cv, ty)
}

// EncodeBlockMsgPack encodes a JSON value using Terraform Core's configschema block
// coercion semantics: when the outer block object is non-null, omitted NestingList,
// NestingSet, and NestingMap nested blocks are encoded as empty (non-null) collections
// rather than null, preventing GetRawConfig() LengthInt() panics in AWS SDKv2 resources
// such as aws_instance.
func EncodeBlockMsgPack(raw any, schema *UnifiedSchema) ([]byte, error) {
	if schema == nil {
		return nil, fmt.Errorf("nil schema")
	}
	cv, err := JSONToCtyWithBlock(raw, schema.Block, schema.Type)
	if err != nil {
		return nil, err
	}
	return ctymsgpack.Marshal(cv, schema.Type)
}

// JSONToCtyWithBlock converts a JSON object into a cty.Value while applying Terraform
// block-nesting coercion rules (non-null empty collections for omitted list/set/map blocks).
func JSONToCtyWithBlock(raw any, block *UnifiedBlock, ty cty.Type) (cty.Value, error) {
	if IsUnknownSentinel(raw) {
		return cty.UnknownVal(ty), nil
	}
	if raw == nil {
		return cty.NullVal(ty), nil
	}
	if block == nil || !ty.IsObjectType() {
		return JSONToCty(raw, ty)
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return cty.NilVal, fmt.Errorf("expected object, got %T", raw)
	}
	attrTypes := ty.AttributeTypes()
	vals := make(map[string]cty.Value, len(attrTypes))
	for name, attrTy := range attrTypes {
		v, present := obj[name]
		if nb, isBlock := block.Blocks[name]; isBlock {
			cv, err := encodeNestedBlockValue(v, present, nb, attrTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("block %q: %w", name, err)
			}
			vals[name] = cv
			continue
		}
		if !present || v == nil {
			vals[name] = cty.NullVal(attrTy)
			continue
		}
		if attr, ok := block.Attributes[name]; ok && attr.NestedObj != nil {
			cv, err := encodeNestedAttrValue(v, attr, attrTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("attr %q: %w", name, err)
			}
			vals[name] = cv
			continue
		}
		cv, err := JSONToCty(v, attrTy)
		if err != nil {
			return cty.NilVal, fmt.Errorf("attr %q: %w", name, err)
		}
		vals[name] = cv
	}
	return cty.ObjectVal(vals), nil
}

func encodeNestedBlockValue(raw any, present bool, nb *UnifiedNestedBlock, ty cty.Type) (cty.Value, error) {
	if present && IsUnknownSentinel(raw) {
		return cty.UnknownVal(ty), nil
	}
	if !present || raw == nil {
		switch nb.Mode {
		case NestingList:
			if ty.IsListType() {
				return cty.ListValEmpty(ty.ElementType()), nil
			}
		case NestingSet:
			if ty.IsSetType() {
				return cty.SetValEmpty(ty.ElementType()), nil
			}
		case NestingMap:
			if ty.IsMapType() {
				return cty.MapValEmpty(ty.ElementType()), nil
			}
		case NestingGroup:
			return JSONToCtyWithBlock(map[string]any{}, nb.Block, ty)
		}
		return cty.NullVal(ty), nil
	}
	switch nb.Mode {
	case NestingList:
		arr, ok := raw.([]any)
		if !ok {
			return cty.NilVal, fmt.Errorf("expected array for list block, got %T", raw)
		}
		elemTy := ty.ElementType()
		if len(arr) == 0 {
			return cty.ListValEmpty(elemTy), nil
		}
		items := make([]cty.Value, len(arr))
		for i, elem := range arr {
			cv, err := JSONToCtyWithBlock(elem, nb.Block, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("[%d]: %w", i, err)
			}
			items[i] = cv
		}
		return cty.ListVal(items), nil
	case NestingSet:
		arr, ok := raw.([]any)
		if !ok {
			return cty.NilVal, fmt.Errorf("expected array for set block, got %T", raw)
		}
		elemTy := ty.ElementType()
		if len(arr) == 0 {
			return cty.SetValEmpty(elemTy), nil
		}
		items := make([]cty.Value, len(arr))
		for i, elem := range arr {
			cv, err := JSONToCtyWithBlock(elem, nb.Block, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("[%d]: %w", i, err)
			}
			items[i] = cv
		}
		return cty.SetVal(items), nil
	case NestingMap:
		m, ok := raw.(map[string]any)
		if !ok {
			return cty.NilVal, fmt.Errorf("expected object for map block, got %T", raw)
		}
		elemTy := ty.ElementType()
		if len(m) == 0 {
			return cty.MapValEmpty(elemTy), nil
		}
		items := make(map[string]cty.Value, len(m))
		for k, elem := range m {
			cv, err := JSONToCtyWithBlock(elem, nb.Block, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("[%q]: %w", k, err)
			}
			items[k] = cv
		}
		return cty.MapVal(items), nil
	default:
		return JSONToCtyWithBlock(raw, nb.Block, ty)
	}
}

func encodeNestedAttrValue(raw any, attr *UnifiedAttr, ty cty.Type) (cty.Value, error) {
	if IsUnknownSentinel(raw) {
		return cty.UnknownVal(ty), nil
	}
	if raw == nil {
		return cty.NullVal(ty), nil
	}
	switch attr.NestedMode {
	case NestingList:
		arr, ok := raw.([]any)
		if !ok {
			return cty.NilVal, fmt.Errorf("expected array for nested list attr, got %T", raw)
		}
		elemTy := ty.ElementType()
		if len(arr) == 0 {
			return cty.ListValEmpty(elemTy), nil
		}
		items := make([]cty.Value, len(arr))
		for i, elem := range arr {
			cv, err := JSONToCtyWithBlock(elem, attr.NestedObj, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("[%d]: %w", i, err)
			}
			items[i] = cv
		}
		return cty.ListVal(items), nil
	case NestingSet:
		arr, ok := raw.([]any)
		if !ok {
			return cty.NilVal, fmt.Errorf("expected array for nested set attr, got %T", raw)
		}
		elemTy := ty.ElementType()
		if len(arr) == 0 {
			return cty.SetValEmpty(elemTy), nil
		}
		items := make([]cty.Value, len(arr))
		for i, elem := range arr {
			cv, err := JSONToCtyWithBlock(elem, attr.NestedObj, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("[%d]: %w", i, err)
			}
			items[i] = cv
		}
		return cty.SetVal(items), nil
	case NestingMap:
		m, ok := raw.(map[string]any)
		if !ok {
			return cty.NilVal, fmt.Errorf("expected object for nested map attr, got %T", raw)
		}
		elemTy := ty.ElementType()
		if len(m) == 0 {
			return cty.MapValEmpty(elemTy), nil
		}
		items := make(map[string]cty.Value, len(m))
		for k, elem := range m {
			cv, err := JSONToCtyWithBlock(elem, attr.NestedObj, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("[%q]: %w", k, err)
			}
			items[k] = cv
		}
		return cty.MapVal(items), nil
	default:
		return JSONToCtyWithBlock(raw, attr.NestedObj, ty)
	}
}

func DecodeMsgPack(data []byte, ty cty.Type) (any, error) {
	if len(data) == 0 {
		return nil, nil
	}
	cv, err := ctymsgpack.Unmarshal(data, ty)
	if err != nil {
		return nil, err
	}
	return CtyToJSON(cv), nil
}

// ComputeProposedNewState merges priorState and config according to the Terraform
// ProposedNewObject semantics so both SDKv2 (v5) and Plugin Framework (v6) providers
// receive an accurate ProposedNewState during PlanResourceChange.
func ComputeProposedNewState(priorRaw, configRaw any, schema *UnifiedSchema) any {
	if configRaw == nil {
		// Delete operation: proposed new state is null.
		return nil
	}
	if schema == nil || schema.Block == nil {
		return configRaw
	}
	priorMap, _ := priorRaw.(map[string]any)
	configMap, _ := configRaw.(map[string]any)
	return mergeBlock(priorMap, configMap, schema.Block)
}

func mergeBlock(prior, config map[string]any, block *UnifiedBlock) map[string]any {
	out := make(map[string]any, len(block.Attributes)+len(block.Blocks))
	for name, attr := range block.Attributes {
		cfgVal, hasCfg := config[name]
		priorVal, hasPrior := prior[name]

		switch {
		case attr.Computed && !attr.Optional && !attr.Required:
			// Computed-only: preserve prior value when present; otherwise null.
			if hasPrior {
				out[name] = priorVal
			} else {
				out[name] = nil
			}
		case attr.Computed && attr.Optional:
			// Optional+Computed: explicit non-null config wins; otherwise preserve prior.
			if hasCfg && cfgVal != nil {
				if attr.NestedObj != nil && attr.NestedMode == NestingSingle {
					pSub, _ := priorVal.(map[string]any)
					cSub, _ := cfgVal.(map[string]any)
					out[name] = mergeBlock(pSub, cSub, attr.NestedObj)
				} else {
					out[name] = cfgVal
				}
			} else if hasPrior {
				out[name] = priorVal
			} else {
				out[name] = nil
			}
		default:
			if hasCfg {
				out[name] = cfgVal
			} else {
				out[name] = nil
			}
		}
	}

	for name, nb := range block.Blocks {
		cfgVal, hasCfg := config[name]
		priorVal, hasPrior := prior[name]
		if hasCfg && cfgVal != nil {
			out[name] = cfgVal
		} else if nb.Mode == NestingGroup {
			if hasPrior {
				out[name] = priorVal
			} else {
				out[name] = mergeBlock(nil, nil, nb.Block)
			}
		} else {
			out[name] = nil
		}
	}
	return out
}

func formatAttrPathV5(p *tfplugin5.AttributePath) string {
	if p == nil || len(p.Steps) == 0 {
		return ""
	}
	var b strings.Builder
	for _, s := range p.Steps {
		switch sel := s.Selector.(type) {
		case *tfplugin5.AttributePath_Step_AttributeName:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(sel.AttributeName)
		case *tfplugin5.AttributePath_Step_ElementKeyString:
			fmt.Fprintf(&b, "[%q]", sel.ElementKeyString)
		case *tfplugin5.AttributePath_Step_ElementKeyInt:
			fmt.Fprintf(&b, "[%d]", sel.ElementKeyInt)
		}
	}
	return b.String()
}

func formatAttrPathV6(p *tfplugin6.AttributePath) string {
	if p == nil || len(p.Steps) == 0 {
		return ""
	}
	var b strings.Builder
	for _, s := range p.Steps {
		switch sel := s.Selector.(type) {
		case *tfplugin6.AttributePath_Step_AttributeName:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(sel.AttributeName)
		case *tfplugin6.AttributePath_Step_ElementKeyString:
			fmt.Fprintf(&b, "[%q]", sel.ElementKeyString)
		case *tfplugin6.AttributePath_Step_ElementKeyInt:
			fmt.Fprintf(&b, "[%d]", sel.ElementKeyInt)
		}
	}
	return b.String()
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
