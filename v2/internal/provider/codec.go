package provider

import (
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strings"

	"github.com/fheinonen/substate/v2/internal/provider/tfplugin5"
	"github.com/fheinonen/substate/v2/internal/provider/tfplugin6"
	"github.com/zclconf/go-cty/cty"
	ctymsgpack "github.com/zclconf/go-cty/cty/msgpack"
)

type nestingMode int

const (
	nestingNone nestingMode = iota
	nestingSingle
	nestingList
	nestingSet
	nestingMap
	nestingGroup
)

type unifiedSchema struct {
	version int64
	ty      cty.Type
	block   *unifiedBlock
}

type unifiedBlock struct {
	attrs  map[string]*unifiedAttr
	blocks map[string]*unifiedNestedBlock
}

type unifiedAttr struct {
	name       string
	ty         cty.Type
	required   bool
	optional   bool
	computed   bool
	sensitive  bool
	desc       string
	nestedMode nestingMode
	nestedObj  *unifiedBlock
}

type unifiedNestedBlock struct {
	typeName string
	mode     nestingMode
	block    *unifiedBlock
}

func (us *unifiedSchema) toResourceSchema(providerKey, typeName string) ResourceSchema {
	rs := ResourceSchema{
		ProviderKey: providerKey,
		TypeName:    typeName,
		Version:     us.version,
		Attributes:  make(map[string]AttrSchema),
	}
	if us.block == nil {
		return rs
	}
	for name, a := range us.block.attrs {
		rs.Attributes[name] = AttrSchema{
			Name:        name,
			Type:        a.ty.FriendlyName(),
			Required:    a.required,
			Optional:    a.optional,
			Computed:    a.computed,
			Sensitive:   a.sensitive,
			Description: a.desc,
		}
		if a.required {
			rs.Required = append(rs.Required, name)
		}
	}
	for name, nb := range us.block.blocks {
		tyStr := "object"
		switch nb.mode {
		case nestingList:
			tyStr = "list(object)"
		case nestingSet:
			tyStr = "set(object)"
		case nestingMap:
			tyStr = "map(object)"
		}
		rs.Attributes[name] = AttrSchema{
			Name:     name,
			Type:     tyStr,
			Optional: true,
		}
	}
	rs.Sensitive = collectSensitivePaths(us.block)
	sort.Strings(rs.Required)
	return rs
}

func collectSensitivePaths(block *unifiedBlock) []string {
	if block == nil {
		return nil
	}
	var out []string
	var walk func(b *unifiedBlock, prefix string)
	walk = func(b *unifiedBlock, prefix string) {
		if b == nil {
			return
		}
		for name, a := range b.attrs {
			p := name
			if prefix != "" {
				p = prefix + "." + name
			}
			if a.sensitive {
				out = append(out, p)
			}
			if a.nestedObj != nil {
				walk(a.nestedObj, p)
			}
		}
		for name, nb := range b.blocks {
			p := name
			if prefix != "" {
				p = prefix + "." + name
			}
			if nb.block != nil {
				walk(nb.block, p)
			}
		}
	}
	walk(block, "")
	sort.Strings(out)
	return out
}

func schemaFromV5(s *tfplugin5.Schema) (*unifiedSchema, error) {
	if s == nil || s.Block == nil {
		return &unifiedSchema{
			ty:    cty.EmptyObject,
			block: &unifiedBlock{attrs: map[string]*unifiedAttr{}, blocks: map[string]*unifiedNestedBlock{}},
		}, nil
	}
	ub, ty, err := blockFromV5(s.Block)
	if err != nil {
		return nil, err
	}
	return &unifiedSchema{version: s.Version, ty: ty, block: ub}, nil
}

func blockFromV5(b *tfplugin5.Schema_Block) (*unifiedBlock, cty.Type, error) {
	ub := &unifiedBlock{
		attrs:  make(map[string]*unifiedAttr, len(b.Attributes)),
		blocks: make(map[string]*unifiedNestedBlock, len(b.BlockTypes)),
	}
	attrTypes := make(map[string]cty.Type, len(b.Attributes)+len(b.BlockTypes))
	for _, a := range b.Attributes {
		ty, err := decodeCtyType(a.Type)
		if err != nil {
			return nil, cty.NilType, fmt.Errorf("v5 attr %q type: %w", a.Name, err)
		}
		ub.attrs[a.Name] = &unifiedAttr{
			name:      a.Name,
			ty:        ty,
			required:  a.Required,
			optional:  a.Optional,
			computed:  a.Computed,
			sensitive: a.Sensitive,
			desc:      a.Description,
		}
		attrTypes[a.Name] = ty
	}
	for _, nb := range b.BlockTypes {
		childBlock, childTy, err := blockFromV5(nb.Block)
		if err != nil {
			return nil, cty.NilType, fmt.Errorf("v5 block %q: %w", nb.TypeName, err)
		}
		mode, wrappedTy := nestingSingle, childTy
		switch nb.Nesting {
		case tfplugin5.Schema_NestedBlock_SINGLE:
			mode, wrappedTy = nestingSingle, childTy
		case tfplugin5.Schema_NestedBlock_GROUP:
			mode, wrappedTy = nestingGroup, childTy
		case tfplugin5.Schema_NestedBlock_LIST:
			mode, wrappedTy = nestingList, cty.List(childTy)
		case tfplugin5.Schema_NestedBlock_SET:
			mode, wrappedTy = nestingSet, cty.Set(childTy)
		case tfplugin5.Schema_NestedBlock_MAP:
			mode, wrappedTy = nestingMap, cty.Map(childTy)
		}
		ub.blocks[nb.TypeName] = &unifiedNestedBlock{typeName: nb.TypeName, mode: mode, block: childBlock}
		attrTypes[nb.TypeName] = wrappedTy
	}
	return ub, cty.Object(attrTypes), nil
}

func schemaFromV6(s *tfplugin6.Schema) (*unifiedSchema, error) {
	if s == nil || s.Block == nil {
		return &unifiedSchema{
			ty:    cty.EmptyObject,
			block: &unifiedBlock{attrs: map[string]*unifiedAttr{}, blocks: map[string]*unifiedNestedBlock{}},
		}, nil
	}
	ub, ty, err := blockFromV6(s.Block)
	if err != nil {
		return nil, err
	}
	return &unifiedSchema{version: s.Version, ty: ty, block: ub}, nil
}

func blockFromV6(b *tfplugin6.Schema_Block) (*unifiedBlock, cty.Type, error) {
	ub := &unifiedBlock{
		attrs:  make(map[string]*unifiedAttr, len(b.Attributes)),
		blocks: make(map[string]*unifiedNestedBlock, len(b.BlockTypes)),
	}
	attrTypes := make(map[string]cty.Type, len(b.Attributes)+len(b.BlockTypes))
	for _, a := range b.Attributes {
		ua, ty, err := attrFromV6(a)
		if err != nil {
			return nil, cty.NilType, fmt.Errorf("v6 attr %q: %w", a.Name, err)
		}
		ub.attrs[a.Name] = ua
		attrTypes[a.Name] = ty
	}
	for _, nb := range b.BlockTypes {
		childBlock, childTy, err := blockFromV6(nb.Block)
		if err != nil {
			return nil, cty.NilType, fmt.Errorf("v6 block %q: %w", nb.TypeName, err)
		}
		mode, wrappedTy := nestingSingle, childTy
		switch nb.Nesting {
		case tfplugin6.Schema_NestedBlock_SINGLE:
			mode, wrappedTy = nestingSingle, childTy
		case tfplugin6.Schema_NestedBlock_GROUP:
			mode, wrappedTy = nestingGroup, childTy
		case tfplugin6.Schema_NestedBlock_LIST:
			mode, wrappedTy = nestingList, cty.List(childTy)
		case tfplugin6.Schema_NestedBlock_SET:
			mode, wrappedTy = nestingSet, cty.Set(childTy)
		case tfplugin6.Schema_NestedBlock_MAP:
			mode, wrappedTy = nestingMap, cty.Map(childTy)
		}
		ub.blocks[nb.TypeName] = &unifiedNestedBlock{typeName: nb.TypeName, mode: mode, block: childBlock}
		attrTypes[nb.TypeName] = wrappedTy
	}
	return ub, cty.Object(attrTypes), nil
}

func attrFromV6(a *tfplugin6.Schema_Attribute) (*unifiedAttr, cty.Type, error) {
	if a.NestedType != nil {
		nestedBlock, objTy, err := nestedObjFromV6(a.NestedType)
		if err != nil {
			return nil, cty.NilType, err
		}
		mode, ty := nestingSingle, objTy
		switch a.NestedType.Nesting {
		case tfplugin6.Schema_Object_SINGLE:
			mode, ty = nestingSingle, objTy
		case tfplugin6.Schema_Object_LIST:
			mode, ty = nestingList, cty.List(objTy)
		case tfplugin6.Schema_Object_SET:
			mode, ty = nestingSet, cty.Set(objTy)
		case tfplugin6.Schema_Object_MAP:
			mode, ty = nestingMap, cty.Map(objTy)
		}
		return &unifiedAttr{
			name:       a.Name,
			ty:         ty,
			required:   a.Required,
			optional:   a.Optional,
			computed:   a.Computed,
			sensitive:  a.Sensitive,
			desc:       a.Description,
			nestedMode: mode,
			nestedObj:  nestedBlock,
		}, ty, nil
	}
	ty, err := decodeCtyType(a.Type)
	if err != nil {
		return nil, cty.NilType, err
	}
	return &unifiedAttr{
		name:      a.Name,
		ty:        ty,
		required:  a.Required,
		optional:  a.Optional,
		computed:  a.Computed,
		sensitive: a.Sensitive,
		desc:      a.Description,
	}, ty, nil
}

func nestedObjFromV6(o *tfplugin6.Schema_Object) (*unifiedBlock, cty.Type, error) {
	ub := &unifiedBlock{
		attrs:  make(map[string]*unifiedAttr, len(o.Attributes)),
		blocks: map[string]*unifiedNestedBlock{},
	}
	attrTypes := make(map[string]cty.Type, len(o.Attributes))
	for _, a := range o.Attributes {
		ua, ty, err := attrFromV6(a)
		if err != nil {
			return nil, cty.NilType, err
		}
		ub.attrs[a.Name] = ua
		attrTypes[a.Name] = ty
	}
	return ub, cty.Object(attrTypes), nil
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

func isUnknownSentinel(v any) bool {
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

func encodeBlockMsgPack(raw any, schema *unifiedSchema) ([]byte, error) {
	if schema == nil {
		return nil, fmt.Errorf("nil schema")
	}
	cv, err := jsonToCtyWithBlock(raw, schema.block, schema.ty)
	if err != nil {
		return nil, err
	}
	return ctymsgpack.Marshal(cv, schema.ty)
}

func jsonToCtyWithBlock(raw any, block *unifiedBlock, ty cty.Type) (cty.Value, error) {
	if isUnknownSentinel(raw) {
		return cty.UnknownVal(ty), nil
	}
	if isNilValue(raw) {
		return cty.NullVal(ty), nil
	}
	if block == nil || !ty.IsObjectType() {
		return jsonToCty(raw, ty)
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return cty.NilVal, fmt.Errorf("expected object, got %T", raw)
	}
	attrTypes := ty.AttributeTypes()
	vals := make(map[string]cty.Value, len(attrTypes))
	for name, attrTy := range attrTypes {
		v, present := obj[name]
		if nb, isBlock := block.blocks[name]; isBlock {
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
		if a, ok := block.attrs[name]; ok && a.nestedObj != nil {
			cv, err := encodeNestedAttrValue(v, a, attrTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("attr %q: %w", name, err)
			}
			vals[name] = cv
			continue
		}
		cv, err := jsonToCty(v, attrTy)
		if err != nil {
			return cty.NilVal, fmt.Errorf("attr %q: %w", name, err)
		}
		vals[name] = cv
	}
	return cty.ObjectVal(vals), nil
}

func encodeNestedBlockValue(raw any, present bool, nb *unifiedNestedBlock, ty cty.Type) (cty.Value, error) {
	if present && isUnknownSentinel(raw) {
		return cty.UnknownVal(ty), nil
	}
	if !present || raw == nil {
		switch nb.mode {
		case nestingList:
			if ty.IsListType() {
				return cty.ListValEmpty(ty.ElementType()), nil
			}
		case nestingSet:
			if ty.IsSetType() {
				return cty.SetValEmpty(ty.ElementType()), nil
			}
		case nestingMap:
			if ty.IsMapType() {
				return cty.MapValEmpty(ty.ElementType()), nil
			}
		case nestingGroup:
			return jsonToCtyWithBlock(map[string]any{}, nb.block, ty)
		}
		return cty.NullVal(ty), nil
	}
	switch nb.mode {
	case nestingList:
		arr, ok := raw.([]any)
		if !ok {
			if m, isMap := raw.(map[string]any); isMap {
				arr = []any{m}
				ok = true
			}
		}
		if !ok {
			return cty.NilVal, fmt.Errorf("expected array for list block, got %T", raw)
		}
		elemTy := ty.ElementType()
		if len(arr) == 0 {
			return cty.ListValEmpty(elemTy), nil
		}
		items := make([]cty.Value, len(arr))
		for i, elem := range arr {
			cv, err := jsonToCtyWithBlock(elem, nb.block, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("[%d]: %w", i, err)
			}
			items[i] = cv
		}
		return cty.ListVal(items), nil
	case nestingSet:
		arr, ok := raw.([]any)
		if !ok {
			if m, isMap := raw.(map[string]any); isMap {
				arr = []any{m}
				ok = true
			}
		}
		if !ok {
			return cty.NilVal, fmt.Errorf("expected array for set block, got %T", raw)
		}
		elemTy := ty.ElementType()
		if len(arr) == 0 {
			return cty.SetValEmpty(elemTy), nil
		}
		items := make([]cty.Value, len(arr))
		for i, elem := range arr {
			cv, err := jsonToCtyWithBlock(elem, nb.block, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("[%d]: %w", i, err)
			}
			items[i] = cv
		}
		return cty.SetVal(items), nil
	case nestingMap:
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
			cv, err := jsonToCtyWithBlock(elem, nb.block, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("[%q]: %w", k, err)
			}
			items[k] = cv
		}
		return cty.MapVal(items), nil
	default:
		return jsonToCtyWithBlock(raw, nb.block, ty)
	}
}

func encodeNestedAttrValue(raw any, attr *unifiedAttr, ty cty.Type) (cty.Value, error) {
	if isUnknownSentinel(raw) {
		return cty.UnknownVal(ty), nil
	}
	if raw == nil {
		return cty.NullVal(ty), nil
	}
	switch attr.nestedMode {
	case nestingList:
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
			cv, err := jsonToCtyWithBlock(elem, attr.nestedObj, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("[%d]: %w", i, err)
			}
			items[i] = cv
		}
		return cty.ListVal(items), nil
	case nestingSet:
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
			cv, err := jsonToCtyWithBlock(elem, attr.nestedObj, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("[%d]: %w", i, err)
			}
			items[i] = cv
		}
		return cty.SetVal(items), nil
	case nestingMap:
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
			cv, err := jsonToCtyWithBlock(elem, attr.nestedObj, elemTy)
			if err != nil {
				return cty.NilVal, fmt.Errorf("[%q]: %w", k, err)
			}
			items[k] = cv
		}
		return cty.MapVal(items), nil
	default:
		return jsonToCtyWithBlock(raw, attr.nestedObj, ty)
	}
}

func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	switch x := v.(type) {
	case map[string]any:
		return x == nil
	case []any:
		return x == nil
	}
	return false
}

func jsonToCty(raw any, ty cty.Type) (cty.Value, error) {
	if isUnknownSentinel(raw) {
		return cty.UnknownVal(ty), nil
	}
	if isNilValue(raw) {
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
		case int:
			return cty.StringVal(fmt.Sprintf("%d", v)), nil
		case int64:
			return cty.StringVal(fmt.Sprintf("%d", v)), nil
		case float64:
			if v == float64(int64(v)) {
				return cty.StringVal(fmt.Sprintf("%d", int64(v))), nil
			}
			return cty.StringVal(fmt.Sprintf("%v", v)), nil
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
			return cty.NilVal, fmt.Errorf("expected bool, got %q", v)
		default:
			return cty.NilVal, fmt.Errorf("expected bool, got %T", raw)
		}
	case ty == cty.Number:
		switch v := raw.(type) {
		case json.Number:
			return cty.ParseNumberVal(v.String())
		case float64:
			return cty.NumberFloatVal(v), nil
		case int:
			return cty.NumberIntVal(int64(v)), nil
		case int64:
			return cty.NumberIntVal(v), nil
		case string:
			return cty.ParseNumberVal(v)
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
			cv, err := jsonToCty(item, elemTy)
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
			cv, err := jsonToCty(item, elemTy)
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
			cv, err := jsonToCty(item, elemTypes[i])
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
			cv, err := jsonToCty(v, elemTy)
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
			cv, err := jsonToCty(v, attrTy)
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
	if isUnknownSentinel(raw) {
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
	case int:
		return cty.NumberIntVal(int64(v)), nil
	case int64:
		return cty.NumberIntVal(v), nil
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

func decodeMsgPackMap(raw []byte, ty cty.Type) (map[string]any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	val, err := ctymsgpack.Unmarshal(raw, ty)
	if err != nil {
		return nil, err
	}
	if val.IsNull() {
		return nil, nil
	}
	res, ok := ctyToJSON(val).(map[string]any)
	if !ok {
		return nil, nil
	}
	return res, nil
}

func ctyToJSON(val cty.Value) any {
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
			out = append(out, ctyToJSON(ev))
		}
		return out
	case ty.IsMapType() || ty.IsObjectType():
		it := val.ElementIterator()
		out := make(map[string]any, val.LengthInt())
		for it.Next() {
			ek, ev := it.Element()
			out[ek.AsString()] = ctyToJSON(ev)
		}
		return out
	default:
		return nil
	}
}

func computeProposedUnified(priorRaw, configRaw map[string]any, schema *unifiedSchema) map[string]any {
	if configRaw == nil {
		return nil
	}
	if schema == nil || schema.block == nil {
		return configRaw
	}
	return mergeBlock(priorRaw, configRaw, schema.block)
}

func mergeBlock(prior, config map[string]any, block *unifiedBlock) map[string]any {
	out := make(map[string]any, len(block.attrs)+len(block.blocks))
	for name, attr := range block.attrs {
		cfgVal, hasCfg := config[name]
		priorVal, hasPrior := prior[name]
		switch {
		case attr.computed && !attr.optional && !attr.required:
			if hasPrior && priorVal != nil {
				out[name] = priorVal
			} else {
				out[name] = map[string]any{UnknownSentinelKey: true}
			}
		case attr.computed && attr.optional:
			if hasCfg && cfgVal != nil {
				if attr.nestedObj != nil && attr.nestedMode == nestingSingle {
					pSub, _ := priorVal.(map[string]any)
					cSub, _ := cfgVal.(map[string]any)
					out[name] = mergeBlock(pSub, cSub, attr.nestedObj)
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
	for name, nb := range block.blocks {
		cfgVal, hasCfg := config[name]
		priorVal, hasPrior := prior[name]
		if hasCfg && cfgVal != nil {
			out[name] = cfgVal
		} else if nb.mode == nestingGroup {
			if hasPrior {
				out[name] = priorVal
			} else {
				out[name] = mergeBlock(nil, nil, nb.block)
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
