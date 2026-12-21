package main

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
)

const (
	hclExprSentinelKey = "$hcl_expr"
)

// deferredExprDep records one upstream node referenced inside a `$hcl_expr`.
type deferredExprDep struct {
	NodeID   string `json:"node_id"`
	Kind     string `json:"kind"`               // "resource", "data", "ephemeral"
	ResType  string `json:"res_type,omitempty"` // e.g. "aws_subnet"
	Name     string `json:"name,omitempty"`     // e.g. "priv"
	Mode     string `json:"mode,omitempty"`     // "single", "count", "for_each"
	IndexKey string `json:"index_key,omitempty"`
	IndexInt int    `json:"index_int,omitempty"`
	IsSelf   bool   `json:"is_self,omitempty"`
}

// deferredProviderFunc records a `provider::<local>::<fn>` call inside a `$hcl_expr`.
type deferredProviderFunc struct {
	HCLName     string `json:"hcl_name"`     // e.g. "provider::aws::arn_parse"
	ProviderKey string `json:"provider_key"` // e.g. "aws:111122223333"
	FuncName    string `json:"func_name"`    // e.g. "arn_parse"
}

// HCLEvalParams is the JSON-RPC input for `hcl.eval`.
type HCLEvalParams struct {
	Expr          string                 `json:"expr"`
	BaseDir       string                 `json:"base_dir,omitempty"`
	Deps          []deferredExprDep      `json:"deps,omitempty"`
	Vars          map[string]any         `json:"vars,omitempty"`
	ProviderFuncs []deferredProviderFunc `json:"provider_funcs,omitempty"`
	NodeStates    map[string]any         `json:"node_states,omitempty"`
	SelfState     any                    `json:"self_state,omitempty"`
}

// HCLEvalResult is the JSON-RPC output for `hcl.eval`.
type HCLEvalResult struct {
	Value   any  `json:"value"`
	Unknown bool `json:"unknown,omitempty"`
}

// exprSource extracts the raw HCL source text for `expr` from the compiler's parsed file map.
func (c *hclCompiler) exprSource(expr hcl.Expression) string {
	rng := expr.Range()
	if f, ok := c.fileBytes[rng.Filename]; ok {
		start := rng.Start.Byte
		end := rng.End.Byte
		if start >= 0 && end >= start && end <= len(f) {
			return string(f[start:end])
		}
	}
	return ""
}

// exprCallsProviderFunc reports whether `expr` invokes any `provider::*` function.
func exprCallsProviderFunc(expr hcl.Expression) bool {
	syn, ok := expr.(hclsyntax.Expression)
	if !ok {
		return false
	}
	found := false
	_ = hclsyntax.VisitAll(syn, func(node hclsyntax.Node) hcl.Diagnostics {
		if fc, ok := node.(*hclsyntax.FunctionCallExpr); ok {
			if strings.HasPrefix(fc.Name, "provider::") {
				found = true
			}
		}
		return nil
	})
	return found
}

// collectProviderFuncs scans `expr` for `provider::<local>::<func>` calls and maps them
// to the compiler's resolved provider keys.
func (c *hclCompiler) collectProviderFuncs(expr hcl.Expression, providerMap map[string]string) []deferredProviderFunc {
	syn, ok := expr.(hclsyntax.Expression)
	if !ok {
		return nil
	}
	seen := make(map[string]bool)
	var out []deferredProviderFunc
	_ = hclsyntax.VisitAll(syn, func(node hclsyntax.Node) hcl.Diagnostics {
		fc, ok := node.(*hclsyntax.FunctionCallExpr)
		if !ok || !strings.HasPrefix(fc.Name, "provider::") {
			return nil
		}
		if seen[fc.Name] {
			return nil
		}
		seen[fc.Name] = true
		parts := strings.Split(fc.Name, "::")
		if len(parts) < 3 {
			return nil
		}
		localProv := parts[1]
		fnName := strings.Join(parts[2:], "::")
		resolvedRef := resolveProviderRef(localProv, providerMap)
		localName := providerLocalName(resolvedRef)
		c.usedProviders[resolvedRef] = localName
		out = append(out, deferredProviderFunc{
			HCLName:     fc.Name,
			ProviderKey: c.providerKeyForRef(resolvedRef),
			FuncName:    fnName,
		})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].HCLName < out[j].HCLName })
	return out
}

// exprUsesLiveDeps returns true if `expr` references any resource, data, or ephemeral block in `invs`.
func exprUsesLiveDeps(expr hcl.Expression, invs []*blockInventory) bool {
	if len(invs) == 0 {
		return false
	}
	for _, trav := range expr.Variables() {
		if matchInventoryForTraversal(trav, invs) != nil {
			return true
		}
	}
	return false
}

func matchInventoryForTraversal(trav hcl.Traversal, invs []*blockInventory) *blockInventory {
	if len(trav) < 2 {
		return nil
	}
	root, ok := trav[0].(hcl.TraverseRoot)
	if !ok {
		return nil
	}
	if root.Name == "data" || root.Name == "ephemeral" {
		if len(trav) < 3 {
			return nil
		}
		ta, ok1 := trav[1].(hcl.TraverseAttr)
		na, ok2 := trav[2].(hcl.TraverseAttr)
		if !ok1 || !ok2 {
			return nil
		}
		for _, inv := range invs {
			if inv.kind == root.Name && inv.resType == ta.Name && inv.name == na.Name {
				return inv
			}
		}
		return nil
	}
	na, ok2 := trav[1].(hcl.TraverseAttr)
	if !ok2 {
		return nil
	}
	for _, inv := range invs {
		if inv.kind == "resource" && inv.resType == root.Name && inv.name == na.Name {
			return inv
		}
	}
	return nil
}

// exprNeedsDeferredDueToTransform checks whether `expr` performs a non-passthrough operation
// (such as `upper(res.attr)`, `split(...)`, `cidrsubnet(...)`, `for` over a resource attribute,
// conditional on a resource attribute, binary/unary op on a resource attribute, or mangled sentinel)
// that cannot be accurately represented by static `$ref`/`$concat` string substitution.
func exprNeedsDeferredDueToTransform(expr hcl.Expression, val cty.Value, invs []*blockInventory) bool {
	if hasCorruptedRefSentinel(val) {
		return true
	}
	if !exprUsesLiveDeps(expr, invs) {
		return false
	}
	syn, ok := expr.(hclsyntax.Expression)
	if !ok {
		return false
	}
	needs := false
	_ = hclsyntax.VisitAll(syn, func(node hclsyntax.Node) hcl.Diagnostics {
		if needs {
			return nil
		}
		switch n := node.(type) {
		case *hclsyntax.FunctionCallExpr:
			if strings.HasPrefix(n.Name, "provider::") {
				needs = true
				return nil
			}
			// Only passthrough container/serialization functions safely preserve $ref sentinels.
			if isRefPassthroughFunc(n.Name) {
				return nil
			}
			for _, arg := range n.Args {
				if exprUsesLiveDeps(arg, invs) {
					needs = true
					return nil
				}
			}
		case *hclsyntax.ConditionalExpr:
			if exprUsesLiveDeps(n.Condition, invs) {
				needs = true
			}
		case *hclsyntax.BinaryOpExpr:
			if exprUsesLiveDeps(n.LHS, invs) || exprUsesLiveDeps(n.RHS, invs) {
				needs = true
			}
		case *hclsyntax.UnaryOpExpr:
			if exprUsesLiveDeps(n.Val, invs) {
				needs = true
			}
		case *hclsyntax.ForExpr:
			// `for x in aws_subnet.priv : x.id` works if iterating instances,
			// EXCEPT if the loop body transforms/filters or iterates a resource's own attribute (e.g. `aws_vpc.a.tags`).
			if exprUsesLiveDeps(n.CollExpr, invs) {
				needs = true
			}
		case *hclsyntax.SplatExpr:
			if exprUsesLiveDeps(n.Source, invs) {
				needs = true
			}
		}
		return nil
	})
	return needs
}

func isRefPassthroughFunc(name string) bool {
	switch name {
	case "jsonencode", "tolist", "toset", "tomap", "tostring", "sensitive", "nonsensitive":
		return true
	default:
		return false
	}
}

// hasCorruptedRefSentinel detects when a function mutated our sentinel string (e.g. upper/replace/substr).
func hasCorruptedRefSentinel(val cty.Value) bool {
	if val == cty.NilVal || val.IsNull() || !val.IsKnown() {
		return false
	}
	v, _ := val.UnmarkDeep()
	ty := v.Type()
	switch {
	case ty == cty.String:
		s := v.AsString()
		if !strings.Contains(strings.ToUpper(s), "SUBSTATE_REF") {
			return false
		}
		if _, _, ok := parseRefSentinel(s); ok {
			return false
		}
		if parts, ok := splitEmbeddedRefs(s); ok {
			// Verify no residual half-mangled marker remains in literal string pieces.
			for _, p := range parts {
				if lit, isStr := p.(string); isStr && strings.Contains(strings.ToUpper(lit), "SUBSTATE_REF") {
					return true
				}
			}
			return false
		}
		return true
	case ty.IsListType() || ty.IsSetType() || ty.IsTupleType() || ty.IsMapType() || ty.IsObjectType():
		it := v.ElementIterator()
		for it.Next() {
			_, elem := it.Element()
			if hasCorruptedRefSentinel(elem) {
				return true
			}
		}
	}
	return false
}

// buildDeferredExpr constructs the Graph IR `{"$hcl_expr": ...}` object capturing the raw HCL
// expression source, all upstream node dependencies, static scope variables, and `provider::*` calls.
func (c *hclCompiler) buildDeferredExpr(
	expr hcl.Expression,
	ctx *hcl.EvalContext,
	invs []*blockInventory,
	selfNodeID string,
) (map[string]any, error) {
	src := c.exprSource(expr)
	if src == "" {
		return nil, fmt.Errorf("cannot defer expression: source text unavailable for range %s", expr.Range())
	}

	// Collect all upstream node dependencies referenced in `expr`.
	var deps []deferredExprDep
	seenDep := make(map[string]bool)
	addInvDeps := func(inv *blockInventory) {
		modeStr := "single"
		if inv.mode == instCount {
			modeStr = "count"
		} else if inv.mode == instForEach {
			modeStr = "for_each"
		}
		for _, inst := range inv.instances {
			if seenDep[inst.fullAddr] {
				continue
			}
			seenDep[inst.fullAddr] = true
			deps = append(deps, deferredExprDep{
				NodeID:   inst.fullAddr,
				Kind:     inv.kind,
				ResType:  inv.resType,
				Name:     inv.name,
				Mode:     modeStr,
				IndexKey: inst.indexKey,
				IndexInt: inst.indexInt,
			})
		}
	}

	referencesSelf := false
	for _, trav := range expr.Variables() {
		if len(trav) > 0 {
			if r, ok := trav[0].(hcl.TraverseRoot); ok && r.Name == "self" {
				referencesSelf = true
				continue
			}
		}
		if inv := matchInventoryForTraversal(trav, invs); inv != nil {
			addInvDeps(inv)
		}
	}
	if referencesSelf && selfNodeID != "" && !seenDep["self:"+selfNodeID] {
		deps = append(deps, deferredExprDep{
			NodeID: selfNodeID,
			IsSelf: true,
		})
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].NodeID < deps[j].NodeID })

	// Capture static context variables (`var`, `local`, `each`, `count`, `path`, `terraform`, `module`)
	// excluding live resource/data/ephemeral proxy roots (those are hydrated live at eval time).
	liveRoots := map[string]bool{"data": true, "ephemeral": true}
	for _, inv := range invs {
		if inv.kind == "resource" {
			liveRoots[inv.resType] = true
		}
	}
	capturedVars := make(map[string]any)
	if ctx != nil {
		for k, v := range ctx.Variables {
			if liveRoots[k] {
				continue
			}
			// Only capture variables actually referenced by `expr` to keep IR compact!
			if !exprReferencesRoot(expr, k) {
				continue
			}
			capturedVars[k] = ctyToIRValue(v)
		}
	}

	provFuncs := c.collectProviderFuncs(expr, c.currentProviderMap)

	obj := map[string]any{
		hclExprSentinelKey: src,
		"base_dir":         c.currentModDir,
	}
	if len(deps) > 0 {
		obj["deps"] = deps
	}
	if len(capturedVars) > 0 {
		obj["vars"] = capturedVars
	}
	if len(provFuncs) > 0 {
		obj["provider_funcs"] = provFuncs
	}
	return obj, nil
}

func exprReferencesRoot(expr hcl.Expression, rootName string) bool {
	for _, trav := range expr.Variables() {
		if len(trav) > 0 {
			if r, ok := trav[0].(hcl.TraverseRoot); ok && r.Name == rootName {
				return true
			}
		}
	}
	return false
}

// EvalDeferredHCL evaluates a deferred HCL expression (`hcl.eval` RPC) using live upstream
// resource/data/ephemeral states and optional provider-defined functions via `pool`.
func EvalDeferredHCL(ctx context.Context, pool *ProviderPool, params HCLEvalParams) (*HCLEvalResult, error) {
	expr, diags := hclsyntax.ParseExpression([]byte(params.Expr), "<hcl_eval>", hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		return nil, fmt.Errorf("parse deferred expr %q: %s", params.Expr, diags.Error())
	}

	baseDir := params.BaseDir
	if baseDir == "" {
		baseDir = "."
	}
	fns := hclStdFunctions(baseDir)

	// Bind provider-defined functions (`provider::<local>::<fn>`) to `pool.CallFunction`.
	for _, pf := range params.ProviderFuncs {
		pfCopy := pf
		fns[pfCopy.HCLName] = providerBoundFunction(ctx, pool, pfCopy.ProviderKey, pfCopy.FuncName)
	}

	vars := make(map[string]cty.Value)
	for k, raw := range params.Vars {
		cv, err := jsonToCtyDynamicWithUnknown(raw)
		if err != nil {
			return nil, fmt.Errorf("convert var %q: %w", k, err)
		}
		vars[k] = cv
	}

	// Reconstruct resource / data / ephemeral objects from `params.Deps` + `params.NodeStates`.
	type groupKey struct {
		kind    string
		resType string
		name    string
		mode    string
	}
	groups := make(map[groupKey][]deferredExprDep)
	for _, dep := range params.Deps {
		if dep.IsSelf {
			continue
		}
		gk := groupKey{kind: dep.Kind, resType: dep.ResType, name: dep.Name, mode: dep.Mode}
		groups[gk] = append(groups[gk], dep)
	}

	resByType := make(map[string]map[string]cty.Value)
	dataByType := make(map[string]map[string]cty.Value)
	ephByType := make(map[string]map[string]cty.Value)

	stateForNode := func(nodeID string) (cty.Value, error) {
		raw, ok := params.NodeStates[nodeID]
		if !ok || raw == nil {
			return cty.UnknownVal(cty.DynamicPseudoType), nil
		}
		return jsonToCtyDynamicWithUnknown(raw)
	}

	for gk, depList := range groups {
		var val cty.Value
		switch gk.mode {
		case "count":
			maxIdx := -1
			for _, d := range depList {
				if d.IndexInt > maxIdx {
					maxIdx = d.IndexInt
				}
			}
			elems := make([]cty.Value, maxIdx+1)
			for i := range elems {
				elems[i] = cty.NullVal(cty.DynamicPseudoType)
			}
			for _, d := range depList {
				cv, err := stateForNode(d.NodeID)
				if err != nil {
					return nil, err
				}
				elems[d.IndexInt] = cv
			}
			val = cty.TupleVal(elems)
		case "for_each":
			m := make(map[string]cty.Value, len(depList))
			for _, d := range depList {
				cv, err := stateForNode(d.NodeID)
				if err != nil {
					return nil, err
				}
				m[d.IndexKey] = cv
			}
			val = cty.ObjectVal(m)
		default:
			cv, err := stateForNode(depList[0].NodeID)
			if err != nil {
				return nil, err
			}
			val = cv
		}

		switch gk.kind {
		case "data":
			if dataByType[gk.resType] == nil {
				dataByType[gk.resType] = make(map[string]cty.Value)
			}
			dataByType[gk.resType][gk.name] = val
		case "ephemeral":
			if ephByType[gk.resType] == nil {
				ephByType[gk.resType] = make(map[string]cty.Value)
			}
			ephByType[gk.resType][gk.name] = val
		default:
			if resByType[gk.resType] == nil {
				resByType[gk.resType] = make(map[string]cty.Value)
			}
			resByType[gk.resType][gk.name] = val
		}
	}

	for rtype, names := range resByType {
		vars[rtype] = cty.ObjectVal(names)
	}
	if len(dataByType) > 0 {
		dm := make(map[string]cty.Value, len(dataByType))
		for dt, names := range dataByType {
			dm[dt] = cty.ObjectVal(names)
		}
		vars["data"] = cty.ObjectVal(dm)
	}
	if len(ephByType) > 0 {
		em := make(map[string]cty.Value, len(ephByType))
		for et, names := range ephByType {
			em[et] = cty.ObjectVal(names)
		}
		vars["ephemeral"] = cty.ObjectVal(em)
	}
	if params.SelfState != nil {
		sv, err := jsonToCtyDynamicWithUnknown(params.SelfState)
		if err != nil {
			return nil, fmt.Errorf("convert self_state: %w", err)
		}
		vars["self"] = sv
	}

	evalCtx := &hcl.EvalContext{
		Variables: vars,
		Functions: fns,
	}

	val, evalDiags := expr.Value(evalCtx)
	if evalDiags.HasErrors() {
		// If any referenced upstream state is currently unknown/null during planning, propagate unknown
		// gracefully rather than failing the plan prematurely.
		for _, dep := range params.Deps {
			if dep.IsSelf {
				if params.SelfState == nil {
					return &HCLEvalResult{Value: map[string]any{UnknownSentinelKey: true}, Unknown: true}, nil
				}
				continue
			}
			if _, ok := params.NodeStates[dep.NodeID]; !ok {
				return &HCLEvalResult{Value: map[string]any{UnknownSentinelKey: true}, Unknown: true}, nil
			}
		}
		return nil, fmt.Errorf("eval deferred expr %q: %s", params.Expr, evalDiags.Error())
	}

	val, _ = val.UnmarkDeep()
	if !val.IsKnown() {
		return &HCLEvalResult{
			Value:   map[string]any{UnknownSentinelKey: true},
			Unknown: true,
		}, nil
	}
	return &HCLEvalResult{
		Value:   ctyToIRValue(val),
		Unknown: false,
	}, nil
}

// jsonToCtyDynamicWithUnknown converts arbitrary JSON (with `{"$unknown": true}` sentinels)
// into a dynamic cty.Value suitable for HCL2 evaluation.
func jsonToCtyDynamicWithUnknown(raw any) (cty.Value, error) {
	if raw == nil {
		return cty.NullVal(cty.DynamicPseudoType), nil
	}
	if IsUnknownSentinel(raw) {
		return cty.UnknownVal(cty.DynamicPseudoType), nil
	}
	switch x := raw.(type) {
	case bool:
		return cty.BoolVal(x), nil
	case string:
		return cty.StringVal(x), nil
	case float64:
		return cty.NumberFloatVal(x), nil
	case int64:
		return cty.NumberIntVal(x), nil
	case int:
		return cty.NumberIntVal(int64(x)), nil
	case []any:
		elems := make([]cty.Value, len(x))
		for i, item := range x {
			cv, err := jsonToCtyDynamicWithUnknown(item)
			if err != nil {
				return cty.NilVal, err
			}
			elems[i] = cv
		}
		return cty.TupleVal(elems), nil
	case map[string]any:
		m := make(map[string]cty.Value, len(x))
		for k, item := range x {
			cv, err := jsonToCtyDynamicWithUnknown(item)
			if err != nil {
				return cty.NilVal, err
			}
			m[k] = cv
		}
		return cty.ObjectVal(m), nil
	default:
		return inferDynamicCty(raw)
	}
}

func providerBoundFunction(ctx context.Context, pool *ProviderPool, providerKey, funcName string) function.Function {
	return function.New(&function.Spec{
		VarParam: &function.Parameter{
			Name:             "args",
			Type:             cty.DynamicPseudoType,
			AllowNull:        true,
			AllowUnknown:     true,
			AllowDynamicType: true,
		},
		Type: func(args []cty.Value) (cty.Type, error) {
			return cty.DynamicPseudoType, nil
		},
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			if pool == nil {
				return cty.NilVal, fmt.Errorf("provider::%s::%s requires an active provider pool", providerKey, funcName)
			}
			for _, a := range args {
				if !a.IsKnown() {
					return cty.UnknownVal(cty.DynamicPseudoType), nil
				}
			}
			jsonArgs := make([]any, len(args))
			for i, a := range args {
				unmarked, _ := a.UnmarkDeep()
				jsonArgs[i] = ctyToPlainGo(unmarked)
			}
			res, err := pool.CallProviderFunction(ctx, ProviderCallFunctionParams{
				ProviderKey: providerKey,
				Name:        funcName,
				Arguments:   jsonArgs,
			})
			if err != nil {
				return cty.NilVal, err
			}
			if res.Error != "" {
				return cty.NilVal, fmt.Errorf("provider function %s: %s", funcName, res.Error)
			}
			return jsonToCtyDynamicWithUnknown(res.Result)
		},
	})
}
