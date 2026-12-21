package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/typeexpr"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
)

// --- IR extensions for Tier 1B / Tier 2 / Tier 3 ---

type irMove struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type irImport struct {
	To          string `json:"to"`
	ID          string `json:"id"`
	ProviderKey string `json:"provider_key,omitempty"`
}

type irRemoved struct {
	From    string `json:"from"`
	Destroy bool   `json:"destroy"`
}

type irCondition struct {
	Condition    any    `json:"condition"` // bool or {"$hcl_expr": ...}
	ErrorMessage string `json:"error_message"`
}

type irCheck struct {
	Name       string        `json:"name"`
	Assertions []irCondition `json:"assertions"`
}

type irLifecycle struct {
	PreventDestroy      bool          `json:"prevent_destroy,omitempty"`
	CreateBeforeDestroy bool          `json:"create_before_destroy,omitempty"`
	IgnoreChanges       []string      `json:"ignore_changes,omitempty"`
	ReplaceTriggeredBy  []string      `json:"replace_triggered_by,omitempty"`
	Preconditions       []irCondition `json:"preconditions,omitempty"`
	Postconditions      []irCondition `json:"postconditions,omitempty"`
}

func (lc *irLifecycle) isEmpty() bool {
	if lc == nil {
		return true
	}
	return !lc.PreventDestroy &&
		!lc.CreateBeforeDestroy &&
		len(lc.IgnoreChanges) == 0 &&
		len(lc.ReplaceTriggeredBy) == 0 &&
		len(lc.Preconditions) == 0 &&
		len(lc.Postconditions) == 0
}

// --- .terraform.lock.hcl parser ---

// loadProviderLockfile parses `<rootDir>/.terraform.lock.hcl` and returns a map of
// normalized provider source (e.g. "hashicorp/aws") -> exact pinned version (e.g. "6.75.0").
func loadProviderLockfile(rootDir string) map[string]string {
	out := make(map[string]string)
	lockPath := filepath.Join(rootDir, ".terraform.lock.hcl")
	if _, err := os.Stat(lockPath); err != nil {
		return out
	}
	parser := hclparse.NewParser()
	f, diags := parser.ParseHCLFile(lockPath)
	if diags.HasErrors() || f == nil {
		return out
	}
	schema := &hcl.BodySchema{
		Blocks: []hcl.BlockHeaderSchema{
			{Type: "provider", LabelNames: []string{"source"}},
		},
	}
	content, _, _ := f.Body.PartialContent(schema)
	if content == nil {
		return out
	}
	for _, blk := range content.Blocks {
		if len(blk.Labels) != 1 {
			continue
		}
		attrs, _ := blk.Body.JustAttributes()
		verAttr, ok := attrs["version"]
		if !ok {
			continue
		}
		v, d := verAttr.Expr.Value(nil)
		if d.HasErrors() || v.IsNull() || !v.IsKnown() || v.Type() != cty.String {
			continue
		}
		norm := normalizeProviderSource(blk.Labels[0], blk.Labels[0])
		ver := strings.TrimSpace(v.AsString())
		if ver != "" {
			out[norm] = ver
		}
	}
	return out
}

// --- override.tf / *_override.tf support ---

func isOverrideFile(name string) bool {
	return name == "override.tf" ||
		name == "override.tf.json" ||
		strings.HasSuffix(name, "_override.tf") ||
		strings.HasSuffix(name, "_override.tf.json")
}

// mergedBlockBody overlays attributes and nested blocks from `override` onto `base`,
// matching Terraform/OpenTofu override file semantics (override attributes replace
// base attributes of the same name; override nested blocks replace base blocks of the same type).
type mergedBlockBody struct {
	base     hcl.Body
	override hcl.Body
}

func (m *mergedBlockBody) Content(schema *hcl.BodySchema) (*hcl.BodyContent, hcl.Diagnostics) {
	bc, bdiags := m.base.Content(schema)
	oc, odiags := m.override.Content(schema)
	return mergeBodyContents(bc, oc), append(bdiags, odiags...)
}

func (m *mergedBlockBody) PartialContent(schema *hcl.BodySchema) (*hcl.BodyContent, hcl.Body, hcl.Diagnostics) {
	bc, brem, bdiags := m.base.PartialContent(schema)
	oc, orem, odiags := m.override.PartialContent(schema)
	return mergeBodyContents(bc, oc), &mergedBlockBody{base: brem, override: orem}, append(bdiags, odiags...)
}

func (m *mergedBlockBody) JustAttributes() (hcl.Attributes, hcl.Diagnostics) {
	ba, bdiags := m.base.JustAttributes()
	oa, odiags := m.override.JustAttributes()
	out := make(hcl.Attributes, len(ba)+len(oa))
	for k, v := range ba {
		out[k] = v
	}
	for k, v := range oa {
		out[k] = v
	}
	return out, append(bdiags, odiags...)
}

func (m *mergedBlockBody) MissingItemRange() hcl.Range {
	return m.base.MissingItemRange()
}

func mergeBodyContents(base, over *hcl.BodyContent) *hcl.BodyContent {
	if base == nil {
		return over
	}
	if over == nil {
		return base
	}
	out := &hcl.BodyContent{
		Attributes:       make(hcl.Attributes, len(base.Attributes)+len(over.Attributes)),
		MissingItemRange: base.MissingItemRange,
	}
	for k, v := range base.Attributes {
		out.Attributes[k] = v
	}
	for k, v := range over.Attributes {
		out.Attributes[k] = v
	}
	overTypes := make(map[string]bool)
	for _, b := range over.Blocks {
		overTypes[b.Type] = true
	}
	for _, b := range base.Blocks {
		if !overTypes[b.Type] {
			out.Blocks = append(out.Blocks, b)
		}
	}
	out.Blocks = append(out.Blocks, over.Blocks...)
	return out
}

// mergeSyntaxBodies merges two *hclsyntax.Body instances into a new *hclsyntax.Body
// when both are native HCL syntax (preserving full AST traversal for dynamic blocks & lifecycle),
// falling back to mergedBlockBody for JSON/mixed bodies.
func mergeBodies(base, over hcl.Body) hcl.Body {
	bs, okB := base.(*hclsyntax.Body)
	os, okO := over.(*hclsyntax.Body)
	if !okB || !okO {
		return &mergedBlockBody{base: base, override: over}
	}
	merged := &hclsyntax.Body{
		Attributes: make(hclsyntax.Attributes, len(bs.Attributes)+len(os.Attributes)),
		SrcRange:   bs.SrcRange,
		EndRange:   bs.EndRange,
	}
	for k, a := range bs.Attributes {
		merged.Attributes[k] = a
	}
	for k, a := range os.Attributes {
		merged.Attributes[k] = a
	}
	overBlockTypes := make(map[string]bool)
	for _, blk := range os.Blocks {
		overBlockTypes[blk.Type] = true
	}
	for _, blk := range bs.Blocks {
		if !overBlockTypes[blk.Type] {
			merged.Blocks = append(merged.Blocks, blk)
		}
	}
	merged.Blocks = append(merged.Blocks, os.Blocks...)
	return merged
}

func blockMergeKey(blk *hcl.Block) string {
	return blk.Type + "\x00" + strings.Join(blk.Labels, "\x00")
}

func applyOverrideBlock(list []*hcl.Block, over *hcl.Block) []*hcl.Block {
	key := blockMergeKey(over)
	for i, existing := range list {
		if blockMergeKey(existing) == key {
			cloned := *existing
			cloned.Body = mergeBodies(existing.Body, over.Body)
			list[i] = &cloned
			return list
		}
	}
	return append(list, over)
}

// --- Variable type constraints, optional() defaults, nullable, sensitive, validation ---

var variableBlockSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{
		{Name: "type"},
		{Name: "default"},
		{Name: "description"},
		{Name: "nullable"},
		{Name: "sensitive"},
		{Name: "ephemeral"},
	},
	Blocks: []hcl.BlockHeaderSchema{
		{Type: "validation"},
	},
}

func evalVariableBlock(
	vb *hcl.Block,
	modAddrPrefix string,
	inputVars map[string]cty.Value,
	varBaseCtx *hcl.EvalContext,
) (cty.Value, error) {
	vname := vb.Labels[0]
	content, _, diags := vb.Body.PartialContent(variableBlockSchema)
	if diags.HasErrors() {
		return cty.NilVal, fmt.Errorf("module %q variable %q: %s", modAddrPrefix, vname, diags.Error())
	}

	// Parse optional `type` constraint with `optional(type, default)` defaults.
	var wantType cty.Type = cty.DynamicPseudoType
	var typeDefaults *typeexpr.Defaults
	if typeAttr, ok := content.Attributes["type"]; ok {
		ty, defs, tdiags := typeexpr.TypeConstraintWithDefaults(typeAttr.Expr)
		if tdiags.HasErrors() {
			return cty.NilVal, fmt.Errorf("module %q variable %q type: %s", modAddrPrefix, vname, tdiags.Error())
		}
		wantType = ty
		typeDefaults = defs
	}

	nullable := true
	if nullAttr, ok := content.Attributes["nullable"]; ok {
		nv, ndiags := nullAttr.Expr.Value(varBaseCtx)
		if !ndiags.HasErrors() && nv.Type() == cty.Bool && !nv.IsNull() {
			nullable = nv.True()
		}
	}

	isSensitive := false
	if sensAttr, ok := content.Attributes["sensitive"]; ok {
		sv, sdiags := sensAttr.Expr.Value(varBaseCtx)
		if !sdiags.HasErrors() && sv.Type() == cty.Bool && !sv.IsNull() {
			isSensitive = sv.True()
		}
	}

	hasDefault := false
	var defaultVal cty.Value = cty.NullVal(cty.DynamicPseudoType)
	if defAttr, ok := content.Attributes["default"]; ok {
		dv, ddiags := defAttr.Expr.Value(varBaseCtx)
		if ddiags.HasErrors() {
			return cty.NilVal, fmt.Errorf("module %q variable %q default: %s", modAddrPrefix, vname, ddiags.Error())
		}
		defaultVal = dv
		hasDefault = true
	}

	var val cty.Value
	if supplied, ok := inputVars[vname]; ok {
		if supplied.IsNull() && !nullable {
			if hasDefault {
				val = defaultVal
			} else {
				return cty.NilVal, fmt.Errorf("module %q variable %q is non-nullable but received null", modAddrPrefix, vname)
			}
		} else {
			val = supplied
		}
	} else if hasDefault {
		val = defaultVal
	} else {
		val = cty.NullVal(cty.DynamicPseudoType)
	}

	// Apply `optional()` defaults and type conversion when value does not carry raw $ref sentinels
	// that conflict with non-string target types.
	if wantType != cty.DynamicPseudoType && val != cty.NilVal && !val.IsNull() && val.IsKnown() {
		if typeDefaults != nil {
			val = typeDefaults.Apply(val)
		}
		if !containsRefSentinel(val) {
			converted, err := convert.Convert(val, wantType)
			if err != nil {
				return cty.NilVal, fmt.Errorf("module %q variable %q value does not match type %s: %w", modAddrPrefix, vname, wantType.FriendlyName(), err)
			}
			val = converted
		}
	} else if wantType != cty.DynamicPseudoType && val != cty.NilVal && val.IsNull() {
		val = cty.NullVal(wantType)
	}

	if isSensitive && val != cty.NilVal && val.IsKnown() {
		val = val.Mark(sensitiveMark)
	}

	// Evaluate `validation { condition = ...; error_message = ... }` blocks (skip if value contains $ref sentinel).
	if len(content.Blocks) > 0 && !containsRefSentinel(val) {
		valUnmarked, _ := val.UnmarkDeep()
		vctx := &hcl.EvalContext{
			Variables: map[string]cty.Value{
				"var": cty.ObjectVal(map[string]cty.Value{vname: valUnmarked}),
			},
			Functions: varBaseCtx.Functions,
		}
		for _, vblk := range content.Blocks {
			if vblk.Type != "validation" {
				continue
			}
			vattrs, _ := vblk.Body.JustAttributes()
			condAttr, hasCond := vattrs["condition"]
			if !hasCond {
				continue
			}
			cv, cdiags := condAttr.Expr.Value(vctx)
			if cdiags.HasErrors() {
				continue
			}
			cv, _ = cv.UnmarkDeep()
			if cv.Type() == cty.Bool && !cv.IsNull() && cv.IsKnown() && !cv.True() {
				msg := fmt.Sprintf("variable %q failed validation", vname)
				if msgAttr, ok := vattrs["error_message"]; ok {
					if mv, mdiags := msgAttr.Expr.Value(vctx); !mdiags.HasErrors() && mv.Type() == cty.String && !mv.IsNull() {
						msg = mv.AsString()
					}
				}
				return cty.NilVal, fmt.Errorf("module %q variable %q validation failed: %s", modAddrPrefix, vname, msg)
			}
		}
	}

	return val, nil
}

func containsRefSentinel(val cty.Value) bool {
	if val == cty.NilVal || val.IsNull() || !val.IsKnown() {
		return false
	}
	v, _ := val.UnmarkDeep()
	ty := v.Type()
	switch {
	case ty == cty.String:
		return strings.Contains(v.AsString(), substateRefPrefix)
	case ty.IsListType() || ty.IsSetType() || ty.IsTupleType() || ty.IsMapType() || ty.IsObjectType():
		it := v.ElementIterator()
		for it.Next() {
			_, elem := it.Element()
			if containsRefSentinel(elem) {
				return true
			}
		}
	}
	return false
}

// --- Address formatting helper for `moved`, `import`, `removed`, `replace_triggered_by` ---

func traversalToAddress(expr hcl.Expression, modAddrPrefix string) string {
	travs := expr.Variables()
	if len(travs) == 0 {
		if v, diags := expr.Value(nil); !diags.HasErrors() && v.Type() == cty.String && !v.IsNull() {
			addr := strings.TrimSpace(v.AsString())
			if modAddrPrefix != "" && !strings.HasPrefix(addr, modAddrPrefix+".") {
				return modAddrPrefix + "." + addr
			}
			return addr
		}
		return ""
	}
	t := travs[0]
	var b strings.Builder
	for i, step := range t {
		switch s := step.(type) {
		case hcl.TraverseRoot:
			b.WriteString(s.Name)
		case hcl.TraverseAttr:
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(s.Name)
		case hcl.TraverseIndex:
			if s.Key.Type() == cty.Number {
				iv, _ := s.Key.AsBigFloat().Int64()
				fmt.Fprintf(&b, "[%d]", iv)
			} else if s.Key.Type() == cty.String {
				fmt.Fprintf(&b, "[%q]", s.Key.AsString())
			}
		}
	}
	addr := b.String()
	if addr == "" {
		return ""
	}
	if modAddrPrefix != "" {
		return modAddrPrefix + "." + addr
	}
	return addr
}

// --- Lifecycle parser ---

var lifecycleSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{
		{Name: "prevent_destroy"},
		{Name: "create_before_destroy"},
		{Name: "ignore_changes"},
		{Name: "replace_triggered_by"},
	},
	Blocks: []hcl.BlockHeaderSchema{
		{Type: "precondition"},
		{Type: "postcondition"},
	},
}

func (c *hclCompiler) parseResourceLifecycle(
	body hcl.Body,
	ctx *hcl.EvalContext,
	modAddrPrefix string,
	selfNodeID string,
	invs []*blockInventory,
) (*irLifecycle, error) {
	lcOuter := &hcl.BodySchema{
		Blocks: []hcl.BlockHeaderSchema{{Type: "lifecycle"}},
	}
	content, _, _ := body.PartialContent(lcOuter)
	if content == nil || len(content.Blocks) == 0 {
		return nil, nil
	}

	lc := &irLifecycle{}
	for _, lblk := range content.Blocks {
		lcContent, diags := lblk.Body.Content(lifecycleSchema)
		if diags.HasErrors() {
			for _, d := range diags {
				if d.Severity == hcl.DiagError && (d.Summary == "Unsupported block type" || d.Summary == "Unsupported argument") {
					return nil, fmt.Errorf("lifecycle: %s (unsupported by native tfshim HCL2 compiler; set SUBSTATE_HCL_COMPILER=scripts/tofu-to-ir.py as a fallback)", diags.Error())
				}
			}
			return nil, fmt.Errorf("lifecycle: %s", diags.Error())
		}
		if a, ok := lcContent.Attributes["prevent_destroy"]; ok {
			if v, d := a.Expr.Value(ctx); !d.HasErrors() && v.Type() == cty.Bool && !v.IsNull() {
				lc.PreventDestroy = v.True()
			}
		}
		if a, ok := lcContent.Attributes["create_before_destroy"]; ok {
			if v, d := a.Expr.Value(ctx); !d.HasErrors() && v.Type() == cty.Bool && !v.IsNull() {
				lc.CreateBeforeDestroy = v.True()
			}
		}
		if a, ok := lcContent.Attributes["ignore_changes"]; ok {
			lc.IgnoreChanges = extractIgnoreChanges(a.Expr)
		}
		if a, ok := lcContent.Attributes["replace_triggered_by"]; ok {
			lc.ReplaceTriggeredBy = extractReplaceTriggeredBy(a.Expr, modAddrPrefix, invs)
		}
		for _, cblk := range lcContent.Blocks {
			if cblk.Type != "precondition" && cblk.Type != "postcondition" {
				continue
			}
			cond, err := c.evalConditionBlock(cblk, ctx, selfNodeID, invs)
			if err != nil {
				return nil, fmt.Errorf("lifecycle.%s: %w", cblk.Type, err)
			}
			if cblk.Type == "precondition" {
				lc.Preconditions = append(lc.Preconditions, cond)
			} else {
				lc.Postconditions = append(lc.Postconditions, cond)
			}
		}
	}
	if lc.isEmpty() {
		return nil, nil
	}
	return lc, nil
}

func extractIgnoreChanges(expr hcl.Expression) []string {
	// Handles both `ignore_changes = all` and `ignore_changes = [tags, tags["Env"], ami]`.
	if syn, ok := expr.(*hclsyntax.ScopeTraversalExpr); ok {
		if len(syn.Traversal) == 1 {
			if root, ok := syn.Traversal[0].(hcl.TraverseRoot); ok && root.Name == "all" {
				return []string{"all"}
			}
		}
	}
	var out []string
	seen := make(map[string]bool)
	addPath := func(p string) {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if tup, ok := expr.(*hclsyntax.TupleConsExpr); ok {
		for _, elem := range tup.Exprs {
			travs := elem.Variables()
			if len(travs) > 0 {
				addPath(formatTraversalSimple(travs[0]))
			} else if v, d := elem.Value(nil); !d.HasErrors() && v.Type() == cty.String && !v.IsNull() {
				addPath(v.AsString())
			}
		}
	} else {
		for _, trav := range expr.Variables() {
			addPath(formatTraversalSimple(trav))
		}
	}
	sort.Strings(out)
	return out
}

func formatTraversalSimple(t hcl.Traversal) string {
	var b strings.Builder
	for i, step := range t {
		switch s := step.(type) {
		case hcl.TraverseRoot:
			b.WriteString(s.Name)
		case hcl.TraverseAttr:
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(s.Name)
		case hcl.TraverseIndex:
			if s.Key.Type() == cty.Number {
				iv, _ := s.Key.AsBigFloat().Int64()
				fmt.Fprintf(&b, "[%d]", iv)
			} else if s.Key.Type() == cty.String {
				fmt.Fprintf(&b, "[%q]", s.Key.AsString())
			}
		}
	}
	return b.String()
}

func extractReplaceTriggeredBy(expr hcl.Expression, modAddrPrefix string, invs []*blockInventory) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}

	resolveItem := func(itemExpr hcl.Expression) {
		travs := itemExpr.Variables()
		if len(travs) == 0 {
			return
		}
		t := travs[0]
		if len(t) < 2 {
			return
		}
		root, ok := t[0].(hcl.TraverseRoot)
		if !ok {
			return
		}
		// Match against local inventories to resolve node_id (with optional index).
		for _, inv := range invs {
			var match bool
			var rest []hcl.Traverser
			if root.Name == "data" && inv.kind == "data" && len(t) >= 3 {
				ta, ok1 := t[1].(hcl.TraverseAttr)
				na, ok2 := t[2].(hcl.TraverseAttr)
				if ok1 && ok2 && ta.Name == inv.resType && na.Name == inv.name {
					match = true
					rest = t[3:]
				}
			} else if inv.kind == "resource" {
				na, ok2 := t[1].(hcl.TraverseAttr)
				if ok2 && root.Name == inv.resType && na.Name == inv.name {
					match = true
					rest = t[2:]
				}
			}
			if !match {
				continue
			}
			if inv.mode == instSingle {
				if len(inv.instances) > 0 {
					add(inv.instances[0].fullAddr)
				}
				return
			}
			if len(rest) > 0 {
				if idx, isIdx := rest[0].(hcl.TraverseIndex); isIdx {
					for _, inst := range inv.instances {
						if inv.mode == instCount && idx.Key.Type() == cty.Number {
							iv, _ := idx.Key.AsBigFloat().Int64()
							if int(iv) == inst.indexInt {
								add(inst.fullAddr)
								return
							}
						} else if inv.mode == instForEach && idx.Key.Type() == cty.String {
							if idx.Key.AsString() == inst.indexKey {
								add(inst.fullAddr)
								return
							}
						}
					}
				}
			}
			for _, inst := range inv.instances {
				add(inst.fullAddr)
			}
			return
		}
		// Fallback: literal traversal address.
		add(traversalToAddress(itemExpr, modAddrPrefix))
	}

	if tup, ok := expr.(*hclsyntax.TupleConsExpr); ok {
		for _, elem := range tup.Exprs {
			resolveItem(elem)
		}
	} else {
		resolveItem(expr)
	}
	sort.Strings(out)
	return out
}

func (c *hclCompiler) evalConditionBlock(
	blk *hcl.Block,
	ctx *hcl.EvalContext,
	selfNodeID string,
	invs []*blockInventory,
) (irCondition, error) {
	attrs, diags := blk.Body.JustAttributes()
	if diags.HasErrors() {
		return irCondition{}, fmt.Errorf("%s", diags.Error())
	}
	condAttr, ok := attrs["condition"]
	if !ok {
		return irCondition{}, fmt.Errorf("missing required attribute 'condition'")
	}
	msg := "condition failed"
	if msgAttr, ok := attrs["error_message"]; ok {
		if mv, md := msgAttr.Expr.Value(ctx); !md.HasErrors() && mv.Type() == cty.String && !mv.IsNull() {
			msg = mv.AsString()
		}
	}

	// Check if expression references `self.*` or any live resource/data/ephemeral/provider::*
	referencesSelf := false
	for _, trav := range condAttr.Expr.Variables() {
		if len(trav) > 0 {
			if r, ok := trav[0].(hcl.TraverseRoot); ok && r.Name == "self" {
				referencesSelf = true
				break
			}
		}
	}

	if referencesSelf || exprUsesLiveDeps(condAttr.Expr, invs) || exprCallsProviderFunc(condAttr.Expr) {
		deferred, err := c.buildDeferredExpr(condAttr.Expr, ctx, invs, selfNodeID)
		if err != nil {
			return irCondition{}, err
		}
		return irCondition{Condition: deferred, ErrorMessage: msg}, nil
	}

	cv, cdiags := condAttr.Expr.Value(ctx)
	if cdiags.HasErrors() {
		deferred, err := c.buildDeferredExpr(condAttr.Expr, ctx, invs, selfNodeID)
		if err != nil {
			return irCondition{}, fmt.Errorf("condition: %s", cdiags.Error())
		}
		return irCondition{Condition: deferred, ErrorMessage: msg}, nil
	}
	cv, _ = cv.UnmarkDeep()
	if cv.Type() == cty.Bool && !cv.IsNull() && cv.IsKnown() {
		return irCondition{Condition: cv.True(), ErrorMessage: msg}, nil
	}
	return irCondition{Condition: ctyToIRValue(cv), ErrorMessage: msg}, nil
}

// --- Top-level `moved`, `import`, `removed`, `check` parsers ---

func (c *hclCompiler) parseRefactoringAndChecks(
	pm *parsedModule,
	modAddrPrefix string,
	ctx *hcl.EvalContext,
	invs []*blockInventory,
	providerMap map[string]string,
) error {
	for _, mb := range pm.moveds {
		attrs, _ := mb.Body.JustAttributes()
		fromAttr, hasFrom := attrs["from"]
		toAttr, hasTo := attrs["to"]
		if !hasFrom || !hasTo {
			continue
		}
		fromAddr := traversalToAddress(fromAttr.Expr, modAddrPrefix)
		toAddr := traversalToAddress(toAttr.Expr, modAddrPrefix)
		if fromAddr != "" && toAddr != "" {
			c.moves = append(c.moves, irMove{From: fromAddr, To: toAddr})
		}
	}

	for _, ib := range pm.imports {
		attrs, _ := ib.Body.JustAttributes()
		toAttr, hasTo := attrs["to"]
		idAttr, hasID := attrs["id"]
		if !hasTo || !hasID {
			continue
		}
		toAddr := traversalToAddress(toAttr.Expr, modAddrPrefix)
		idVal, idDiags := idAttr.Expr.Value(ctx)
		if idDiags.HasErrors() || idVal.Type() != cty.String || idVal.IsNull() {
			return fmt.Errorf("import block %q id: must evaluate to a string", toAddr)
		}
		pkey := ""
		if pAttr, hasP := attrs["provider"]; hasP {
			rawRef := traversalToProviderRef(pAttr.Expr)
			if rawRef != "" {
				resolved := resolveProviderRef(rawRef, providerMap)
				pkey = c.providerKeyForRef(resolved)
			}
		}
		c.imports = append(c.imports, irImport{
			To:          toAddr,
			ID:          idVal.AsString(),
			ProviderKey: pkey,
		})
	}

	for _, rb := range pm.removeds {
		rSchema := &hcl.BodySchema{
			Attributes: []hcl.AttributeSchema{{Name: "from"}},
			Blocks:     []hcl.BlockHeaderSchema{{Type: "lifecycle"}},
		}
		rc, _, _ := rb.Body.PartialContent(rSchema)
		if rc == nil {
			continue
		}
		fromAttr, hasFrom := rc.Attributes["from"]
		if !hasFrom {
			continue
		}
		fromAddr := traversalToAddress(fromAttr.Expr, modAddrPrefix)
		destroy := true
		for _, lb := range rc.Blocks {
			if lb.Type == "lifecycle" {
				lattrs, _ := lb.Body.JustAttributes()
				if da, ok := lattrs["destroy"]; ok {
					if dv, d := da.Expr.Value(ctx); !d.HasErrors() && dv.Type() == cty.Bool && !dv.IsNull() {
						destroy = dv.True()
					}
				}
			}
		}
		if fromAddr != "" {
			c.removed = append(c.removed, irRemoved{From: fromAddr, Destroy: destroy})
		}
	}

	for _, cb := range pm.checks {
		cname := ""
		if len(cb.Labels) > 0 {
			cname = cb.Labels[0]
		}
		if modAddrPrefix != "" {
			cname = modAddrPrefix + "." + cname
		}
		cSchema := &hcl.BodySchema{
			Blocks: []hcl.BlockHeaderSchema{
				{Type: "data", LabelNames: []string{"type", "name"}},
				{Type: "assert"},
			},
		}
		cc, _, diags := cb.Body.PartialContent(cSchema)
		if diags.HasErrors() || cc == nil {
			continue
		}
		chk := irCheck{Name: cname}
		for _, ab := range cc.Blocks {
			if ab.Type != "assert" {
				continue
			}
			cond, err := c.evalConditionBlock(ab, ctx, "", invs)
			if err != nil {
				return fmt.Errorf("check %q assert: %w", cname, err)
			}
			chk.Assertions = append(chk.Assertions, cond)
		}
		if len(chk.Assertions) > 0 {
			c.checks = append(c.checks, chk)
		}
	}
	return nil
}
