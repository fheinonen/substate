package projection

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

// ImportTFJSONReq imports evaluated JSON output from `terraform show -json` or `tofu show -json`
// (either a saved plan's `planned_values` or a state's `values`), flattening nested modules,
// `for_each`, and `count` instances directly into schema-validated CoW branch patches.
// When `configuration` is present (from `terraform/tofu show -json <plan>`), implicit attribute
// references are restored as `$ref` expressions and GraphStore dependency edges.
type ImportTFJSONReq struct {
	TxID         string `json:"tx_id,omitempty"`
	AgentID      string `json:"agent_id,omitempty"`
	Path         string `json:"path,omitempty"`
	JSONContent  string `json:"json_content,omitempty"`
	AccountID    string `json:"account_id,omitempty"`
	Region       string `json:"region,omitempty"`
	ProviderKey  string `json:"provider_key,omitempty"` // optional override; otherwise inferred from type prefix
	NodePrefix   string `json:"node_prefix,omitempty"`  // optional namespace prefix (e.g. "net.") for multi-workspace isolation
	PruneMissing bool   `json:"prune_missing,omitempty"`
	PrunePrefix  string `json:"prune_prefix,omitempty"` // scopes PruneMissing to nodes matching this prefix (defaults to NodePrefix when set)
}

type tfShowDoc struct {
	PlannedValues *tfShowValues `json:"planned_values"`
	Values        *tfShowValues `json:"values"`
	Configuration *tfShowConfig `json:"configuration"`
}

type tfShowValues struct {
	RootModule *tfShowModule `json:"root_module"`
}

type tfShowModule struct {
	Address      string           `json:"address"`
	Resources    []tfShowResource `json:"resources"`
	ChildModules []*tfShowModule  `json:"child_modules"`
}

type tfShowResource struct {
	Address      string         `json:"address"`
	Mode         string         `json:"mode"` // "managed" | "data"
	Type         string         `json:"type"`
	Name         string         `json:"name"`
	ProviderName string         `json:"provider_name"`
	Values       map[string]any `json:"values"`
	DependsOn    []string       `json:"depends_on"`
}

type tfShowConfig struct {
	RootModule *tfConfigModule `json:"root_module"`
}

type tfConfigModule struct {
	Resources   []tfConfigResource       `json:"resources"`
	ModuleCalls map[string]*tfModuleCall `json:"module_calls"`
}

type tfModuleCall struct {
	Expressions map[string]any  `json:"expressions"`
	Module      *tfConfigModule `json:"module"`
}

type tfConfigResource struct {
	Address     string         `json:"address"`
	Mode        string         `json:"mode"`
	Type        string         `json:"type"`
	Name        string         `json:"name"`
	Expressions map[string]any `json:"expressions"`
	DependsOn   []string       `json:"depends_on"`
}

type parsedConfigRefs struct {
	modulePrefix string
	expressions  map[string][]string // attr -> references
	dependsOn    []string
}

// TFJSONResourcePatch is a schema-filtered, $ref-restored resource parsed from `tofu`/`terraform show -json`.
type TFJSONResourcePatch struct {
	RawAddress   string
	NodeID       string
	ProviderKey  string
	TypeName     string
	Config       map[string]any
	ExplicitDeps []string
}

// ParseEvaluatedTFJSON parses `terraform show -json` / `tofu show -json` output into normalized,
// schema-filtered resource patches with `$ref` expressions and dependency edges restored from
// `configuration.root_module`. Used by both `hcl import-tfjson` and Module-Backed Blueprints.
func ParseEvaluatedTFJSON(ctx context.Context, eng *tx.Engine, raw []byte, nodePrefix, providerKeyOverride string) ([]TFJSONResourcePatch, error) {
	var doc tfShowDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("parse tfjson: %v", err), false, "ensure input is valid terraform/tofu show -json output", nil)
	}

	var root *tfShowModule
	if doc.PlannedValues != nil && doc.PlannedValues.RootModule != nil {
		root = doc.PlannedValues.RootModule
	} else if doc.Values != nil && doc.Values.RootModule != nil {
		root = doc.Values.RootModule
	}
	if root == nil {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "tfjson contains neither planned_values.root_module nor values.root_module", false, "pass output of 'terraform show -json' or 'tofu show -json'", nil)
	}

	var resources []tfShowResource
	var walk func(m *tfShowModule)
	walk = func(m *tfShowModule) {
		if m == nil {
			return
		}
		for _, r := range m.Resources {
			if r.Mode == "" || r.Mode == "managed" {
				resources = append(resources, r)
			}
		}
		for _, cm := range m.ChildModules {
			walk(cm)
		}
	}
	walk(root)
	sort.Slice(resources, func(i, j int) bool { return resources[i].Address < resources[j].Address })

	// Index configuration expressions & depends_on by normalized base address (without [index_key]).
	cfgByBaseAddr := make(map[string]parsedConfigRefs)
	if doc.Configuration != nil && doc.Configuration.RootModule != nil {
		var walkCfg func(modPrefix string, cm *tfConfigModule)
		walkCfg = func(modPrefix string, cm *tfConfigModule) {
			if cm == nil {
				return
			}
			for _, cr := range cm.Resources {
				if cr.Mode != "" && cr.Mode != "managed" {
					continue
				}
				base := cr.Address
				if base == "" {
					base = cr.Type + "." + cr.Name
				}
				fullBase := base
				if modPrefix != "" {
					fullBase = modPrefix + "." + base
				}
				attrRefs := make(map[string][]string, len(cr.Expressions))
				for attrName, exprObj := range cr.Expressions {
					if refs := collectExpressionRefs(exprObj); len(refs) > 0 {
						attrRefs[attrName] = refs
					}
				}
				cfgByBaseAddr[stripTFIndices(fullBase)] = parsedConfigRefs{
					modulePrefix: modPrefix,
					expressions:  attrRefs,
					dependsOn:    cr.DependsOn,
				}
			}
			callNames := make([]string, 0, len(cm.ModuleCalls))
			for k := range cm.ModuleCalls {
				callNames = append(callNames, k)
			}
			sort.Strings(callNames)
			for _, callName := range callNames {
				mc := cm.ModuleCalls[callName]
				if mc == nil || mc.Module == nil {
					continue
				}
				childPrefix := "module." + callName
				if modPrefix != "" {
					childPrefix = modPrefix + "." + childPrefix
				}
				walkCfg(childPrefix, mc.Module)
			}
		}
		walkCfg("", doc.Configuration.RootModule)
	}

	importedByAddr := make(map[string]tfShowResource, len(resources))
	importedByBase := make(map[string][]string, len(resources))
	for _, r := range resources {
		addr := r.Address
		if addr == "" {
			addr = r.Type + "." + r.Name
		}
		importedByAddr[addr] = r
		base := stripTFIndices(addr)
		importedByBase[base] = append(importedByBase[base], addr)
	}

	existingNodes, err := eng.Store.ListNodes(ctx, store.NodeFilter{})
	if err != nil {
		return nil, err
	}
	existingSet := make(map[string]bool, len(existingNodes))
	for _, n := range existingNodes {
		existingSet[n.NodeID] = true
	}

	out := make([]TFJSONResourcePatch, 0, len(resources))
	for _, r := range resources {
		rawAddr := r.Address
		if rawAddr == "" {
			rawAddr = r.Type + "." + r.Name
		}
		nodeID := nodePrefix + rawAddr

		pKey := providerKeyOverride
		if pKey == "" {
			pKey = inferProviderKey(r.Type)
		}

		sc, _ := eng.DescribeSchema(ctx, pKey, r.Type)
		cfg := filterWritableConfig(r.Values, sc)

		var explicitDeps []string
		addDep := func(targetRaw string) {
			if targetRaw == "" || targetRaw == rawAddr {
				return
			}
			prefixed := nodePrefix + targetRaw
			if _, ok := importedByAddr[targetRaw]; ok {
				explicitDeps = append(explicitDeps, prefixed)
				return
			}
			if existingSet[prefixed] {
				explicitDeps = append(explicitDeps, prefixed)
				return
			}
			if instances, ok := importedByBase[stripTFIndices(targetRaw)]; ok {
				for _, instAddr := range instances {
					if instAddr != rawAddr {
						explicitDeps = append(explicitDeps, nodePrefix+instAddr)
					}
				}
				return
			}
			if existingSet[targetRaw] {
				explicitDeps = append(explicitDeps, targetRaw)
			}
		}

		for _, dep := range r.DependsOn {
			addDep(dep)
		}

		normBase := stripTFIndices(rawAddr)
		if cref, hasCfg := cfgByBaseAddr[normBase]; hasCfg {
			instModPrefix := extractModulePrefix(rawAddr)

			for _, d := range cref.dependsOn {
				resolved := qualifyModuleRef(instModPrefix, d)
				addDep(resolved)
			}

			attrNames := make([]string, 0, len(cref.expressions))
			for k := range cref.expressions {
				attrNames = append(attrNames, k)
			}
			sort.Strings(attrNames)

			for _, attrName := range attrNames {
				refs := cref.expressions[attrName]
				type refTarget struct {
					nodeAddr string
					attr     string
				}
				var rawTargets []refTarget
				seenTarget := make(map[string]bool)
				hasAttrForNode := make(map[string]bool)

				for _, refStr := range refs {
					tAddr, tAttr, ok := parseConfigRef(instModPrefix, refStr)
					if !ok || tAddr == rawAddr {
						continue
					}
					resolvedAddr := ""
					if _, exact := importedByAddr[tAddr]; exact {
						resolvedAddr = tAddr
					} else if insts := importedByBase[stripTFIndices(tAddr)]; len(insts) == 1 {
						resolvedAddr = insts[0]
					} else if len(insts) > 1 {
						for _, ia := range insts {
							addDep(ia)
						}
						continue
					} else if existingSet[nodePrefix+tAddr] {
						resolvedAddr = tAddr
					}
					if resolvedAddr == "" {
						continue
					}
					if tAttr != "" {
						hasAttrForNode[resolvedAddr] = true
					}
					key := resolvedAddr + "#" + tAttr
					if !seenTarget[key] {
						seenTarget[key] = true
						rawTargets = append(rawTargets, refTarget{nodeAddr: resolvedAddr, attr: tAttr})
					}
				}
				targets := make([]refTarget, 0, len(rawTargets))
				for _, t := range rawTargets {
					if t.attr == "" && hasAttrForNode[t.nodeAddr] {
						continue
					}
					targets = append(targets, t)
				}

				restoredAsRef := false
				if len(targets) == 1 && targets[0].attr != "" && isWritableAttr(sc, attrName) {
					t := targets[0]
					curVal, hasCur := cfg[attrName]
					canReplace := false
					if !hasCur || curVal == nil {
						canReplace = true
					} else if isScalarVal(curVal) {
						if targetRes, ok := importedByAddr[t.nodeAddr]; ok {
							if tv, hasTV := targetRes.Values[t.attr]; !hasTV || tv == nil || fmt.Sprint(tv) == fmt.Sprint(curVal) {
								canReplace = true
							}
						} else {
							canReplace = true
						}
					}
					if canReplace {
						cfg[attrName] = map[string]any{
							"$ref": nodePrefix + t.nodeAddr,
							"attr": t.attr,
						}
						restoredAsRef = true
					}
				}

				if !restoredAsRef {
					for _, t := range targets {
						addDep(t.nodeAddr)
					}
				}
			}
		}

		out = append(out, TFJSONResourcePatch{
			RawAddress:   rawAddr,
			NodeID:       nodeID,
			ProviderKey:  pKey,
			TypeName:     r.Type,
			Config:       cfg,
			ExplicitDeps: dedupSortedStrings(explicitDeps),
		})
	}
	return out, nil
}

// ImportEvaluatedTFJSON projects `terraform show -json` / `tofu show -json` output into a CoW branch,
// giving 100% legacy module/`for_each`/`count`/stdlib parity while restoring `$ref` edges from
// `configuration.root_module` and supporting prefix-scoped pruning for Git/agent coexistence.
func ImportEvaluatedTFJSON(ctx context.Context, eng *tx.Engine, req ImportTFJSONReq) (*ImportResult, error) {
	var raw []byte
	if req.JSONContent != "" {
		raw = []byte(req.JSONContent)
	} else if req.Path != "" {
		var err error
		raw, err = os.ReadFile(req.Path)
		if err != nil {
			return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("read tfjson %q: %v", req.Path, err), false, "provide valid terraform/tofu show -json file path", nil)
		}
	} else {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "path or json_content is required", false, "provide path or json_content from terraform/tofu show -json", nil)
	}

	patches, err := ParseEvaluatedTFJSON(ctx, eng, raw, req.NodePrefix, req.ProviderKey)
	if err != nil {
		return nil, err
	}

	existingNodes, err := eng.Store.ListNodes(ctx, store.NodeFilter{})
	if err != nil {
		return nil, err
	}

	txID := req.TxID
	if txID == "" {
		agent := req.AgentID
		if agent == "" {
			agent = "tfjson-importer"
		}
		beg, err := eng.Begin(ctx, tx.BeginReq{
			AgentID:     agent,
			Description: fmt.Sprintf("evaluated Terraform/OpenTofu JSON import (%d resource(s))", len(patches)),
		})
		if err != nil {
			return nil, err
		}
		txID = beg.Branch.TxID
	}

	res := &ImportResult{TxID: txID, ParsedCount: len(patches)}
	seen := make(map[string]bool, len(patches))

	for _, p := range patches {
		seen[p.NodeID] = true
		if _, err := eng.Patch(ctx, tx.PatchReq{
			TxID:         txID,
			Op:           store.PatchUpsert,
			NodeID:       p.NodeID,
			AccountID:    req.AccountID,
			Region:       req.Region,
			ProviderKey:  p.ProviderKey,
			TypeName:     p.TypeName,
			Config:       p.Config,
			ExplicitDeps: p.ExplicitDeps,
		}); err != nil {
			return nil, err
		}
		res.PatchesApplied++
		res.Upserted = append(res.Upserted, p.NodeID)
	}

	if req.PruneMissing {
		prunePrefix := req.PrunePrefix
		if prunePrefix == "" {
			prunePrefix = req.NodePrefix
		}
		var toDel []string
		for _, n := range existingNodes {
			if prunePrefix != "" && !strings.HasPrefix(n.NodeID, prunePrefix) {
				continue
			}
			if !seen[n.NodeID] {
				toDel = append(toDel, n.NodeID)
			}
		}
		sort.Strings(toDel)
		for _, id := range toDel {
			if _, err := eng.Patch(ctx, tx.PatchReq{TxID: txID, Op: store.PatchDelete, NodeID: id}); err != nil {
				return nil, err
			}
			res.PatchesApplied++
			res.Deleted = append(res.Deleted, id)
		}
	}
	return res, nil
}

// collectExpressionRefs recursively extracts all Terraform `references` string lists from a
// `configuration.root_module.resources[].expressions.<attr>` JSON tree.
func collectExpressionRefs(v any) []string {
	var out []string
	var walk func(x any)
	walk = func(x any) {
		switch tv := x.(type) {
		case map[string]any:
			if rawRefs, ok := tv["references"].([]any); ok {
				for _, item := range rawRefs {
					if s, ok := item.(string); ok && s != "" {
						out = append(out, s)
					}
				}
			}
			for k, val := range tv {
				if k == "references" {
					continue
				}
				walk(val)
			}
		case []any:
			for _, item := range tv {
				walk(item)
			}
		}
	}
	walk(v)
	return out
}

// parseConfigRef turns a Terraform configuration reference like "aws_vpc.main.id",
// "module.net.aws_vpc.main.id", or "aws_vpc.main[0].id" into (resourceAddr, attrName, ok).
// Non-resource references (var.*, local.*, data.*, path.*, each.*, count.*, self.*) return ok=false.
func parseConfigRef(modPrefix, ref string) (string, string, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", "", false
	}
	for _, skip := range []string{"var.", "local.", "data.", "path.", "each.", "count.", "self.", "terraform."} {
		if strings.HasPrefix(ref, skip) || strings.Contains(ref, "."+skip) {
			return "", "", false
		}
	}
	full := qualifyModuleRef(modPrefix, ref)
	parts := splitDotOutsideBrackets(full)
	i := 0
	for i+1 < len(parts) && parts[i] == "module" {
		i += 2
	}
	rem := parts[i:]
	if len(rem) < 2 {
		return "", "", false
	}
	// Resource address is <modules...> + <type>.<name[idx]>.
	resAddr := strings.Join(parts[:i+2], ".")
	attr := ""
	if len(rem) >= 3 {
		attr = rem[2]
	}
	return resAddr, attr, true
}

func qualifyModuleRef(modPrefix, ref string) string {
	if modPrefix == "" || strings.HasPrefix(ref, modPrefix+".") {
		return ref
	}
	return modPrefix + "." + ref
}

func extractModulePrefix(addr string) string {
	parts := splitDotOutsideBrackets(addr)
	i := 0
	for i+1 < len(parts) && parts[i] == "module" {
		i += 2
	}
	if i == 0 {
		return ""
	}
	return strings.Join(parts[:i], ".")
}

// stripTFIndices removes all `[...]` index brackets from a Terraform address so
// `module.net["prod"].aws_subnet.app["a"]` normalizes to `module.net.aws_subnet.app`.
func stripTFIndices(addr string) string {
	var b strings.Builder
	depth := 0
	for _, r := range addr {
		if r == '[' {
			depth++
			continue
		}
		if r == ']' {
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func splitDotOutsideBrackets(s string) []string {
	var parts []string
	var cur strings.Builder
	depth := 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' && (i == 0 || s[i-1] != '\\') {
			inQuote = !inQuote
		}
		if !inQuote {
			if c == '[' {
				depth++
			} else if c == ']' && depth > 0 {
				depth--
			} else if c == '.' && depth == 0 {
				parts = append(parts, cur.String())
				cur.Reset()
				continue
			}
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

func isWritableAttr(sc *provider.ResourceSchema, attrName string) bool {
	if sc == nil {
		return true
	}
	attr, known := sc.Attributes[attrName]
	if !known {
		return false
	}
	return !(attr.Computed && !attr.Optional && !attr.Required)
}

func isScalarVal(v any) bool {
	switch v.(type) {
	case string, bool, int, int64, float64:
		return true
	default:
		return false
	}
}
