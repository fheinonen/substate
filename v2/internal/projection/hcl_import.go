package projection

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

// ParsedResource is a single resource block projected from HCL2 files.
type ParsedResource struct {
	NodeID       string         `json:"node_id"`
	ProviderKey  string         `json:"provider_key"`
	TypeName     string         `json:"type_name"`
	Name         string         `json:"name"`
	Config       map[string]any `json:"config"`
	ExplicitDeps []string       `json:"explicit_deps,omitempty"`
}

// ImportReq configures projecting HCL2 source (directory, file, or inline text) into a CoW branch.
type ImportReq struct {
	TxID         string         `json:"tx_id,omitempty"`
	AgentID      string         `json:"agent_id,omitempty"`
	Path         string         `json:"path,omitempty"`
	HCLContent   string         `json:"hcl_content,omitempty"`
	AccountID    string         `json:"account_id,omitempty"`
	Region       string         `json:"region,omitempty"`
	Variables    map[string]any `json:"variables,omitempty"`
	NodePrefix   string         `json:"node_prefix,omitempty"`
	PruneMissing bool           `json:"prune_missing,omitempty"`
	PrunePrefix  string         `json:"prune_prefix,omitempty"`
}

// ImportResult reports the patches emitted into the CoW transaction branch.
type ImportResult struct {
	TxID           string   `json:"tx_id"`
	ParsedCount    int      `json:"parsed_count"`
	PatchesApplied int      `json:"patches_applied"`
	Upserted       []string `json:"upserted,omitempty"`
	Deleted        []string `json:"deleted,omitempty"`
}

// ParseHCL parses HCL2 content or all `.tf` files at path into deterministic ParsedResources.
func ParseHCL(path, inlineContent string, varOverrides map[string]any) ([]ParsedResource, error) {
	parser := hclparse.NewParser()
	var files []*hcl.File

	if inlineContent != "" {
		f, diags := parser.ParseHCL([]byte(inlineContent), "inline.tf")
		if diags.HasErrors() {
			return nil, protocol.NewError(protocol.ErrInvalidArgument, diags.Error(), false, "fix HCL2 syntax errors", nil)
		}
		files = append(files, f)
	} else if path != "" {
		info, err := os.Stat(path)
		if err != nil {
			return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("stat %q: %v", path, err), false, "provide a valid .tf file or directory path", nil)
		}
		var tfPaths []string
		if info.IsDir() {
			entries, err := os.ReadDir(path)
			if err != nil {
				return nil, err
			}
			for _, ent := range entries {
				if !ent.IsDir() && strings.HasSuffix(ent.Name(), ".tf") {
					tfPaths = append(tfPaths, filepath.Join(path, ent.Name()))
				}
			}
			sort.Strings(tfPaths)
		} else {
			tfPaths = []string{path}
		}
		for _, p := range tfPaths {
			f, diags := parser.ParseHCLFile(p)
			if diags.HasErrors() {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, diags.Error(), false, fmt.Sprintf("fix HCL2 syntax errors in %s", p), nil)
			}
			files = append(files, f)
		}
	} else {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "either path or hcl_content is required", false, "provide path or hcl_content", nil)
	}

	vars := make(map[string]any)
	locals := make(map[string]any)

	// Pass 1: collect variables defaults + overrides.
	for _, f := range files {
		body, ok := f.Body.(*hclsyntax.Body)
		if !ok {
			continue
		}
		for _, blk := range body.Blocks {
			if blk.Type == "variable" && len(blk.Labels) == 1 {
				if defAttr, ok := blk.Body.Attributes["default"]; ok {
					if v, err := evalExpr(defAttr.Expr, vars, locals); err == nil {
						vars[blk.Labels[0]] = v
					}
				}
			}
		}
	}
	for k, v := range varOverrides {
		vars[k] = v
	}

	// Pass 2: collect locals.
	for _, f := range files {
		body, ok := f.Body.(*hclsyntax.Body)
		if !ok {
			continue
		}
		for _, blk := range body.Blocks {
			if blk.Type == "locals" {
				for name, attr := range blk.Body.Attributes {
					if v, err := evalExpr(attr.Expr, vars, locals); err == nil {
						locals[name] = v
					}
				}
			}
		}
	}

	// Pass 3: collect resource blocks.
	var resources []ParsedResource
	for _, f := range files {
		body, ok := f.Body.(*hclsyntax.Body)
		if !ok {
			continue
		}
		for _, blk := range body.Blocks {
			if blk.Type != "resource" || len(blk.Labels) != 2 {
				continue
			}
			typeName := blk.Labels[0]
			resName := blk.Labels[1]
			nodeID := typeName + "." + resName
			pKey := inferProviderKey(typeName)

			cfg := make(map[string]any)
			var explicitDeps []string

			attrNames := make([]string, 0, len(blk.Body.Attributes))
			for name := range blk.Body.Attributes {
				attrNames = append(attrNames, name)
			}
			sort.Strings(attrNames)

			for _, name := range attrNames {
				attr := blk.Body.Attributes[name]
				switch name {
				case "provider":
					if v, err := evalExpr(attr.Expr, vars, locals); err == nil {
						if s, ok := v.(string); ok && s != "" {
							pKey = s
						}
					}
				case "depends_on":
					explicitDeps = append(explicitDeps, extractDependsOn(attr.Expr)...)
				default:
					val, err := evalExpr(attr.Expr, vars, locals)
					if err != nil {
						return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("evaluate %s.%s: %v", nodeID, name, err), false, "simplify HCL expression or pass variable value", nil)
					}
					cfg[name] = val
				}
			}

			// Handle nested HCL blocks as maps or lists of maps.
			for _, nb := range blk.Body.Blocks {
				if nb.Type == "lifecycle" {
					continue
				}
				bm := make(map[string]any)
				for an, attr := range nb.Body.Attributes {
					val, err := evalExpr(attr.Expr, vars, locals)
					if err != nil {
						return nil, err
					}
					bm[an] = val
				}
				if existing, ok := cfg[nb.Type]; ok {
					if arr, isArr := existing.([]any); isArr {
						cfg[nb.Type] = append(arr, bm)
					} else {
						cfg[nb.Type] = []any{existing, bm}
					}
				} else {
					cfg[nb.Type] = []any{bm}
				}
			}

			resources = append(resources, ParsedResource{
				NodeID:       nodeID,
				ProviderKey:  pKey,
				TypeName:     typeName,
				Name:         resName,
				Config:       cfg,
				ExplicitDeps: explicitDeps,
			})
		}
	}

	sort.Slice(resources, func(i, j int) bool { return resources[i].NodeID < resources[j].NodeID })
	return resources, nil
}

// ImportIntoBranch parses HCL2 files and emits schema-validated typed patches into a CoW branch.
func ImportIntoBranch(ctx context.Context, eng *tx.Engine, req ImportReq) (*ImportResult, error) {
	parsed, err := ParseHCL(req.Path, req.HCLContent, req.Variables)
	if err != nil {
		return nil, err
	}

	txID := req.TxID
	if txID == "" {
		agentID := req.AgentID
		if agentID == "" {
			agentID = "hcl-importer"
		}
		beg, err := eng.Begin(ctx, tx.BeginReq{
			AgentID:     agentID,
			Description: fmt.Sprintf("HCL2 import (%d resource(s))", len(parsed)),
		})
		if err != nil {
			return nil, err
		}
		txID = beg.Branch.TxID
	}

	existingNodes, err := eng.Store.ListNodes(ctx, store.NodeFilter{})
	if err != nil {
		return nil, err
	}
	existingByID := make(map[string]*store.Node, len(existingNodes))
	for _, n := range existingNodes {
		existingByID[n.NodeID] = n
	}

	parsedSet := make(map[string]bool, len(parsed))
	for _, pr := range parsed {
		parsedSet[pr.NodeID] = true
	}

	res := &ImportResult{
		TxID:        txID,
		ParsedCount: len(parsed),
	}
	seenIDs := make(map[string]bool, len(parsed))
	for _, pr := range parsed {
		nodeID := req.NodePrefix + pr.NodeID
		seenIDs[nodeID] = true
		cfg := pr.Config
		deps := pr.ExplicitDeps
		if req.NodePrefix != "" {
			cfg = prefixInternalRefs(cfg, req.NodePrefix, parsedSet)
			if len(deps) > 0 {
				pDeps := make([]string, len(deps))
				for i, d := range deps {
					if parsedSet[d] {
						pDeps[i] = req.NodePrefix + d
					} else {
						pDeps[i] = d
					}
				}
				deps = pDeps
			}
		}
		if _, err := eng.Patch(ctx, tx.PatchReq{
			TxID:         txID,
			Op:           store.PatchUpsert,
			NodeID:       nodeID,
			AccountID:    req.AccountID,
			Region:       req.Region,
			ProviderKey:  pr.ProviderKey,
			TypeName:     pr.TypeName,
			Config:       cfg,
			ExplicitDeps: deps,
		}); err != nil {
			return nil, err
		}
		res.PatchesApplied++
		res.Upserted = append(res.Upserted, nodeID)
	}

	if req.PruneMissing {
		prunePrefix := req.PrunePrefix
		if prunePrefix == "" {
			prunePrefix = req.NodePrefix
		}
		var toDelete []string
		for id := range existingByID {
			if prunePrefix != "" && !strings.HasPrefix(id, prunePrefix) {
				continue
			}
			if !seenIDs[id] {
				toDelete = append(toDelete, id)
			}
		}
		sort.Strings(toDelete)
		for _, id := range toDelete {
			if _, err := eng.Patch(ctx, tx.PatchReq{
				TxID:   txID,
				Op:     store.PatchDelete,
				NodeID: id,
			}); err != nil {
				return nil, err
			}
			res.PatchesApplied++
			res.Deleted = append(res.Deleted, id)
		}
	}

	return res, nil
}

func prefixInternalRefs(cfg map[string]any, prefix string, parsedSet map[string]bool) map[string]any {
	if cfg == nil {
		return nil
	}
	var walk func(v any) any
	walk = func(v any) any {
		switch tv := v.(type) {
		case map[string]any:
			if ref, ok := tv["$ref"].(string); ok && parsedSet[ref] {
				cp := make(map[string]any, len(tv))
				for k, val := range tv {
					cp[k] = val
				}
				cp["$ref"] = prefix + ref
				return cp
			}
			out := make(map[string]any, len(tv))
			for k, val := range tv {
				out[k] = walk(val)
			}
			return out
		case []any:
			out := make([]any, len(tv))
			for i, item := range tv {
				out[i] = walk(item)
			}
			return out
		default:
			return v
		}
	}
	return walk(cfg).(map[string]any)
}

func inferProviderKey(typeName string) string {
	if idx := strings.IndexByte(typeName, '_'); idx > 0 {
		return typeName[:idx]
	}
	return typeName
}

func extractDependsOn(expr hclsyntax.Expression) []string {
	tup, ok := expr.(*hclsyntax.TupleConsExpr)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range tup.Exprs {
		if trav, ok := item.(*hclsyntax.ScopeTraversalExpr); ok {
			parts := traversalParts(trav.Traversal)
			if len(parts) >= 2 {
				out = append(out, parts[0]+"."+parts[1])
			}
		}
	}
	return out
}

func evalExpr(expr hclsyntax.Expression, vars, locals map[string]any) (any, error) {
	switch e := expr.(type) {
	case *hclsyntax.LiteralValueExpr:
		return ctyToGo(e.Val), nil
	case *hclsyntax.TemplateExpr:
		if e.IsStringLiteral() {
			v, diags := e.Value(nil)
			if diags.HasErrors() {
				return nil, fmt.Errorf("%s", diags.Error())
			}
			return ctyToGo(v), nil
		}
		var parts []any
		hasRef := false
		for _, p := range e.Parts {
			pv, err := evalExpr(p, vars, locals)
			if err != nil {
				return nil, err
			}
			if m, ok := pv.(map[string]any); ok {
				if _, isRef := m["$ref"]; isRef {
					hasRef = true
				}
			}
			parts = append(parts, pv)
		}
		if len(parts) == 1 {
			return parts[0], nil
		}
		if !hasRef {
			var sb strings.Builder
			for _, p := range parts {
				sb.WriteString(fmt.Sprint(p))
			}
			return sb.String(), nil
		}
		return map[string]any{"$concat": parts}, nil
	case *hclsyntax.TemplateWrapExpr:
		return evalExpr(e.Wrapped, vars, locals)
	case *hclsyntax.TupleConsExpr:
		arr := make([]any, 0, len(e.Exprs))
		for _, item := range e.Exprs {
			v, err := evalExpr(item, vars, locals)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		return arr, nil
	case *hclsyntax.ObjectConsExpr:
		m := make(map[string]any, len(e.Items))
		for _, item := range e.Items {
			kv, err := evalObjectKey(item.KeyExpr, vars, locals)
			if err != nil {
				return nil, err
			}
			vv, err := evalExpr(item.ValueExpr, vars, locals)
			if err != nil {
				return nil, err
			}
			m[kv] = vv
		}
		return m, nil
	case *hclsyntax.ScopeTraversalExpr:
		parts := traversalParts(e.Traversal)
		if len(parts) == 0 {
			return nil, nil
		}
		if parts[0] == "var" && len(parts) == 2 {
			if val, ok := vars[parts[1]]; ok {
				return val, nil
			}
			return nil, fmt.Errorf("undefined variable var.%s", parts[1])
		}
		if parts[0] == "local" && len(parts) == 2 {
			if val, ok := locals[parts[1]]; ok {
				return val, nil
			}
			return nil, fmt.Errorf("undefined local local.%s", parts[1])
		}
		if len(parts) >= 3 {
			return map[string]any{
				"$ref": parts[0] + "." + parts[1],
				"attr": strings.Join(parts[2:], "."),
			}, nil
		}
		return strings.Join(parts, "."), nil
	case *hclsyntax.ParenthesesExpr:
		return evalExpr(e.Expression, vars, locals)
	default:
		v, diags := expr.Value(nil)
		if diags.HasErrors() {
			return nil, fmt.Errorf("unsupported HCL expression %T: %s", expr, diags.Error())
		}
		return ctyToGo(v), nil
	}
}

func evalObjectKey(expr hclsyntax.Expression, vars, locals map[string]any) (string, error) {
	if kw, ok := expr.(*hclsyntax.ObjectConsKeyExpr); ok {
		if trav, ok := kw.Wrapped.(*hclsyntax.ScopeTraversalExpr); ok {
			parts := traversalParts(trav.Traversal)
			if len(parts) == 1 {
				return parts[0], nil
			}
		}
		v, err := evalExpr(kw.Wrapped, vars, locals)
		if err != nil {
			return "", err
		}
		return fmt.Sprint(v), nil
	}
	v, err := evalExpr(expr, vars, locals)
	if err != nil {
		return "", err
	}
	return fmt.Sprint(v), nil
}

func traversalParts(t hcl.Traversal) []string {
	var parts []string
	for _, step := range t {
		switch s := step.(type) {
		case hcl.TraverseRoot:
			parts = append(parts, s.Name)
		case hcl.TraverseAttr:
			parts = append(parts, s.Name)
		case hcl.TraverseIndex:
			if s.Key.Type() == cty.String {
				parts = append(parts, s.Key.AsString())
			} else if s.Key.Type() == cty.Number {
				f, _ := s.Key.AsBigFloat().Int64()
				parts = append(parts, fmt.Sprintf("%d", f))
			}
		}
	}
	return parts
}

func ctyToGo(v cty.Value) any {
	if v.IsNull() || !v.IsKnown() {
		return nil
	}
	ty := v.Type()
	switch {
	case ty == cty.String:
		return v.AsString()
	case ty == cty.Bool:
		return v.True()
	case ty == cty.Number:
		bf := v.AsBigFloat()
		if bf.IsInt() {
			i, _ := bf.Int64()
			return float64(i)
		}
		f, _ := bf.Float64()
		return f
	case ty.IsListType() || ty.IsSetType() || ty.IsTupleType():
		var out []any
		for it := v.ElementIterator(); it.Next(); {
			_, ev := it.Element()
			out = append(out, ctyToGo(ev))
		}
		return out
	case ty.IsMapType() || ty.IsObjectType():
		out := make(map[string]any)
		for it := v.ElementIterator(); it.Next(); {
			k, ev := it.Element()
			out[k.AsString()] = ctyToGo(ev)
		}
		return out
	default:
		return fmt.Sprint(v)
	}
}
