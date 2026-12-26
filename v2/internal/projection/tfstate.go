package projection

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

// TFStateV4 models the standard Terraform / OpenTofu state format version 4 JSON document.
type TFStateV4 struct {
	Version          int               `json:"version"`
	TerraformVersion string            `json:"terraform_version"`
	Serial           int64             `json:"serial"`
	Lineage          string            `json:"lineage"`
	Outputs          map[string]any    `json:"outputs"`
	Resources        []TFStateResource `json:"resources"`
	CheckResults     any               `json:"check_results"`
}

// TFStateResource is a resource block entry inside TFStateV4.
type TFStateResource struct {
	Module    string            `json:"module,omitempty"`
	Mode      string            `json:"mode"` // "managed" | "data"
	Type      string            `json:"type"`
	Name      string            `json:"name"`
	Provider  string            `json:"provider"`
	Instances []TFStateInstance `json:"instances"`
}

// TFStateInstance is a single resource instance (or count/for_each element) inside TFStateResource.
type TFStateInstance struct {
	IndexKey            any            `json:"index_key,omitempty"`
	SchemaVersion       int64          `json:"schema_version"`
	Attributes          map[string]any `json:"attributes"`
	SensitiveAttributes []any          `json:"sensitive_attributes"`
	Private             string         `json:"private,omitempty"`
	Dependencies        []string       `json:"dependencies,omitempty"`
}

// ImportTFStateReq configures zero-recreate onboarding of an existing live terraform.tfstate v4 file.
type ImportTFStateReq struct {
	Path        string `json:"path,omitempty"`
	StateJSON   string `json:"state_json,omitempty"`
	AccountID   string `json:"account_id,omitempty"`
	Region      string `json:"region,omitempty"`
	ProviderKey string `json:"provider_key,omitempty"` // optional override; otherwise inferred from provider/type
	NodePrefix  string `json:"node_prefix,omitempty"`  // optional namespace prefix (e.g. "legacy.") for multi-workspace isolation
	Actor       string `json:"actor,omitempty"`
}

// ImportTFStateResult summarizes live nodes and edges seeded directly into the GraphStore.
type ImportTFStateResult struct {
	Serial        int64    `json:"serial"`
	Lineage       string   `json:"lineage,omitempty"`
	ImportedCount int      `json:"imported_count"`
	SkippedData   int      `json:"skipped_data,omitempty"`
	EdgeCount     int      `json:"edge_count"`
	NodeIDs       []string `json:"node_ids"`
}

// ImportTFState seeds live_state, private_state, desired_config, schema_version, and dependency edges
// directly from a Terraform/OpenTofu v4 state file so existing production infrastructure is adopted
// into substate with ZERO resource recreation (subsequent tx.simulate yields NOOP).
func ImportTFState(ctx context.Context, eng *tx.Engine, req ImportTFStateReq) (*ImportTFStateResult, error) {
	var raw []byte
	if strings.TrimSpace(req.StateJSON) != "" {
		raw = []byte(req.StateJSON)
	} else if strings.TrimSpace(req.Path) != "" {
		var err error
		raw, err = os.ReadFile(req.Path)
		if err != nil {
			return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("read tfstate %q: %v", req.Path, err), false, "provide a valid terraform.tfstate file path", nil)
		}
	} else {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "path or state_json is required", false, "provide path or state_json containing terraform.tfstate v4 JSON", nil)
	}

	var doc TFStateV4
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("parse tfstate JSON: %v", err), false, "ensure input is valid terraform.tfstate v4 JSON", nil)
	}
	if doc.Version != 4 {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("unsupported tfstate version %d (expected version 4)", doc.Version), false, "upgrade state to Terraform/OpenTofu format version 4 before importing", nil)
	}

	type pendingNode struct {
		node     *store.Node
		rawDeps  []string
		baseAddr string
	}

	now := eng.Now()
	var pending []pendingNode
	importedSet := make(map[string]bool)
	// Map base resource address (without [index_key]) to all matching imported node IDs so
	// instance.dependencies referencing a for_each/count resource expand accurately.
	byBaseAddr := make(map[string][]string)
	skippedData := 0

	for _, r := range doc.Resources {
		if r.Mode != "" && r.Mode != "managed" {
			skippedData += len(r.Instances)
			continue
		}
		pKey := req.ProviderKey
		if pKey == "" {
			pKey = inferProviderKeyFromStateProvider(r.Provider, r.Type)
		}
		sc, _ := eng.DescribeSchema(ctx, pKey, r.Type)

		baseAddr := r.Type + "." + r.Name
		if r.Module != "" {
			baseAddr = r.Module + "." + baseAddr
		}

		for _, inst := range r.Instances {
			rawAddr := formatTFAddress(baseAddr, inst.IndexKey)
			nodeID := req.NodePrefix + rawAddr

			live := provider.DeepCloneMap(inst.Attributes)
			if live == nil {
				live = map[string]any{}
			}
			desired := filterWritableConfig(live, sc)

			var privBytes []byte
			if strings.TrimSpace(inst.Private) != "" {
				decoded, err := base64.StdEncoding.DecodeString(inst.Private)
				if err != nil {
					return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("decode private state for %s: %v", nodeID, err), false, "verify base64 private field in tfstate", nil)
				}
				privBytes = decoded
			}

			var existingToken int64
			if cur, err := eng.Store.GetNode(ctx, nodeID); err == nil && cur != nil {
				existingToken = cur.FencingToken
			}

			n := &store.Node{
				NodeID:         nodeID,
				AccountID:      req.AccountID,
				Region:         req.Region,
				ProviderKey:    pKey,
				TypeName:       r.Type,
				SchemaVersion:  inst.SchemaVersion,
				DesiredConfig:  desired,
				LiveState:      live,
				PrivateState:   privBytes,
				Status:         store.StatusClean,
				FencingToken:   existingToken,
				LastObservedAt: now,
				UpdatedAt:      now,
			}
			pending = append(pending, pendingNode{
				node:     n,
				rawDeps:  inst.Dependencies,
				baseAddr: baseAddr,
			})
			importedSet[nodeID] = true
			byBaseAddr[baseAddr] = append(byBaseAddr[baseAddr], nodeID)
		}
	}

	sort.Slice(pending, func(i, j int) bool { return pending[i].node.NodeID < pending[j].node.NodeID })

	existingAll, err := eng.Store.ListNodes(ctx, store.NodeFilter{})
	if err != nil {
		return nil, err
	}
	existingSet := make(map[string]bool, len(existingAll))
	for _, n := range existingAll {
		existingSet[n.NodeID] = true
	}

	nodeIDs := make([]string, 0, len(pending))
	totalEdges := 0

	for _, pn := range pending {
		if err := eng.Store.UpsertNode(ctx, pn.node); err != nil {
			return nil, err
		}
		nodeIDs = append(nodeIDs, pn.node.NodeID)

		// Reconstruct dependency edges from instance.dependencies (skipping data sources and self-edges).
		edgeSeen := make(map[string]bool)
		var edges []store.Edge
		addEdge := func(target string) {
			if target == "" || target == pn.node.NodeID || edgeSeen[target] {
				return
			}
			edgeSeen[target] = true
			edges = append(edges, store.Edge{
				FromNodeID: pn.node.NodeID,
				ToNodeID:   target,
				Kind:       "explicit",
			})
		}

		for _, dep := range pn.rawDeps {
			dep = strings.TrimSpace(dep)
			if dep == "" || strings.HasPrefix(dep, "data.") || strings.Contains(dep, ".data.") {
				continue
			}
			prefixed := req.NodePrefix + dep
			if importedSet[prefixed] || existingSet[prefixed] {
				addEdge(prefixed)
				continue
			}
			if targets, ok := byBaseAddr[dep]; ok {
				for _, t := range targets {
					addEdge(t)
				}
				continue
			}
			if importedSet[dep] || existingSet[dep] {
				addEdge(dep)
			}
		}
		sort.Slice(edges, func(i, j int) bool { return edges[i].ToNodeID < edges[j].ToNodeID })
		if err := eng.Store.ReplaceNodeEdges(ctx, pn.node.NodeID, edges); err != nil {
			return nil, err
		}
		totalEdges += len(edges)
	}

	actor := req.Actor
	if actor == "" {
		actor = "tfstate-importer"
	}
	eng.EmitEvent(ctx, store.AuditEvent{
		Kind:     "state.import_tfstate",
		Severity: "success",
		Actor:    actor,
		Summary:  fmt.Sprintf("imported %d live resource(s) and %d edge(s) from tfstate v4 (serial=%d)", len(nodeIDs), totalEdges, doc.Serial),
		Payload: map[string]any{
			"serial":         doc.Serial,
			"lineage":        doc.Lineage,
			"imported_count": len(nodeIDs),
			"skipped_data":   skippedData,
			"edge_count":     totalEdges,
			"node_prefix":    req.NodePrefix,
		},
	})

	return &ImportTFStateResult{
		Serial:        doc.Serial,
		Lineage:       doc.Lineage,
		ImportedCount: len(nodeIDs),
		SkippedData:   skippedData,
		EdgeCount:     totalEdges,
		NodeIDs:       nodeIDs,
	}, nil
}

// ExportTFStateReq configures lossless rollback export from GraphStore to terraform.tfstate v4 JSON.
type ExportTFStateReq struct {
	Filter           store.NodeFilter `json:"filter,omitempty"`
	OutputPath       string           `json:"output_path,omitempty"`
	StripPrefix      string           `json:"strip_prefix,omitempty"`
	Serial           int64            `json:"serial,omitempty"`
	Lineage          string           `json:"lineage,omitempty"`
	TerraformVersion string           `json:"terraform_version,omitempty"`
	IncludeStateJSON bool             `json:"include_state_json,omitempty"` // default true only when OutputPath is empty
}

// ExportTFStateResult reports exported Terraform v4 state metadata (and optional JSON string).
type ExportTFStateResult struct {
	OutputPath    string `json:"output_path,omitempty"`
	Serial        int64  `json:"serial"`
	Lineage       string `json:"lineage"`
	NodeCount     int    `json:"node_count"`
	ResourceCount int    `json:"resource_count"`
	StateJSON     string `json:"state_json,omitempty"`
}

// ExportTFState exports GraphStore nodes into a valid Terraform / OpenTofu state format version 4
// JSON file as a lossless rollback escape hatch. Writes atomically (0600) when OutputPath is set.
func ExportTFState(ctx context.Context, eng *tx.Engine, req ExportTFStateReq) (*ExportTFStateResult, error) {
	nodes, err := eng.Store.ListNodes(ctx, req.Filter)
	if err != nil {
		return nil, err
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].NodeID < nodes[j].NodeID })

	allEdges, err := eng.Store.ListEdges(ctx)
	if err != nil {
		return nil, err
	}

	type parsedAddr struct {
		module   string
		resType  string
		resName  string
		indexKey any
		tfAddr   string
	}
	addrByNodeID := make(map[string]parsedAddr, len(nodes))
	for _, n := range nodes {
		rawID := n.NodeID
		if req.StripPrefix != "" && strings.HasPrefix(rawID, req.StripPrefix) {
			rawID = strings.TrimPrefix(rawID, req.StripPrefix)
		}
		mod, rType, rName, idxKey := parseNodeIDToTFAddress(rawID, n.TypeName)
		base := rType + "." + rName
		if mod != "" {
			base = mod + "." + base
		}
		addrByNodeID[n.NodeID] = parsedAddr{
			module:   mod,
			resType:  rType,
			resName:  rName,
			indexKey: idxKey,
			tfAddr:   formatTFAddress(base, idxKey),
		}
	}

	depsByFrom := make(map[string][]string)
	for _, ed := range allEdges {
		if target, ok := addrByNodeID[ed.ToNodeID]; ok {
			depsByFrom[ed.FromNodeID] = append(depsByFrom[ed.FromNodeID], target.tfAddr)
		}
	}

	type groupKey struct {
		module   string
		resType  string
		resName  string
		provider string
	}
	groups := make(map[groupKey]*TFStateResource)
	var groupOrder []groupKey

	for _, n := range nodes {
		pa := addrByNodeID[n.NodeID]
		provStr := formatStateProvider(n.ProviderKey)
		gk := groupKey{
			module:   pa.module,
			resType:  pa.resType,
			resName:  pa.resName,
			provider: provStr,
		}
		res, exists := groups[gk]
		if !exists {
			res = &TFStateResource{
				Module:   pa.module,
				Mode:     "managed",
				Type:     pa.resType,
				Name:     pa.resName,
				Provider: provStr,
			}
			groups[gk] = res
			groupOrder = append(groupOrder, gk)
		}

		attrs := provider.DeepCloneMap(n.LiveState)
		if attrs == nil {
			attrs = provider.DeepCloneMap(n.DesiredConfig)
		}
		if attrs == nil {
			attrs = map[string]any{}
		}
		var privB64 string
		if len(n.PrivateState) > 0 {
			privB64 = base64.StdEncoding.EncodeToString(n.PrivateState)
		}
		deps := dedupSortedStrings(depsByFrom[n.NodeID])

		res.Instances = append(res.Instances, TFStateInstance{
			IndexKey:            pa.indexKey,
			SchemaVersion:       n.SchemaVersion,
			Attributes:          attrs,
			SensitiveAttributes: []any{},
			Private:             privB64,
			Dependencies:        deps,
		})
	}

	sort.Slice(groupOrder, func(i, j int) bool {
		a, b := groupOrder[i], groupOrder[j]
		if a.module != b.module {
			return a.module < b.module
		}
		if a.resType != b.resType {
			return a.resType < b.resType
		}
		return a.resName < b.resName
	})

	resources := make([]TFStateResource, 0, len(groupOrder))
	for _, gk := range groupOrder {
		resources = append(resources, *groups[gk])
	}

	serial := req.Serial
	if serial <= 0 {
		if maxTok, err := eng.Store.MaxFencingToken(ctx); err == nil && maxTok > 0 {
			serial = maxTok
		} else {
			serial = 1
		}
	}
	lineage := req.Lineage
	if lineage == "" {
		lineage = uuid.NewString()
	}
	tfVer := req.TerraformVersion
	if tfVer == "" {
		tfVer = "1.9.0"
	}

	doc := TFStateV4{
		Version:          4,
		TerraformVersion: tfVer,
		Serial:           serial,
		Lineage:          lineage,
		Outputs:          map[string]any{},
		Resources:        resources,
		CheckResults:     nil,
	}

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	encoded = append(encoded, '\n')

	if req.OutputPath != "" {
		dir := filepath.Dir(req.OutputPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, err
			}
		}
		tmpFile, err := os.CreateTemp(dir, ".substate-tfstate-*.tmp")
		if err != nil {
			return nil, err
		}
		tmpPath := tmpFile.Name()
		if err := tmpFile.Chmod(0o600); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return nil, err
		}
		if _, err := tmpFile.Write(encoded); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return nil, err
		}
		if err := tmpFile.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return nil, err
		}
		if err := os.Rename(tmpPath, req.OutputPath); err != nil {
			_ = os.Remove(tmpPath)
			return nil, err
		}
	}

	out := &ExportTFStateResult{
		OutputPath:    req.OutputPath,
		Serial:        serial,
		Lineage:       lineage,
		NodeCount:     len(nodes),
		ResourceCount: len(resources),
	}
	if req.OutputPath == "" || req.IncludeStateJSON {
		out.StateJSON = string(encoded)
	}
	return out, nil
}

func filterWritableConfig(attrs map[string]any, sc *provider.ResourceSchema) map[string]any {
	cfg := make(map[string]any)
	for k, v := range attrs {
		if v == nil {
			continue
		}
		if sc != nil {
			attr, known := sc.Attributes[k]
			if !known {
				continue
			}
			if attr.Computed && !attr.Optional && !attr.Required {
				continue
			}
		}
		cfg[k] = v
	}
	return cfg
}

func inferProviderKeyFromStateProvider(stateProv, typeName string) string {
	// e.g. `provider["registry.terraform.io/hashicorp/aws"]` or `provider["registry.opentofu.org/hashicorp/aws"].west`
	if start := strings.Index(stateProv, `["`); start >= 0 {
		rest := stateProv[start+2:]
		if end := strings.Index(rest, `"]`); end >= 0 {
			fqn := rest[:end]
			if slash := strings.LastIndexByte(fqn, '/'); slash >= 0 && slash+1 < len(fqn) {
				return fqn[slash+1:]
			}
			if fqn != "" {
				return fqn
			}
		}
	}
	return inferProviderKey(typeName)
}

func formatStateProvider(providerKey string) string {
	if providerKey == "" {
		providerKey = "null"
	}
	if strings.HasPrefix(providerKey, "provider[") {
		return providerKey
	}
	if strings.Contains(providerKey, "/") {
		return fmt.Sprintf(`provider[%q]`, providerKey)
	}
	return fmt.Sprintf(`provider["registry.terraform.io/hashicorp/%s"]`, providerKey)
}

func formatTFAddress(baseAddr string, indexKey any) string {
	if indexKey == nil {
		return baseAddr
	}
	switch v := indexKey.(type) {
	case string:
		return fmt.Sprintf("%s[%q]", baseAddr, v)
	case float64:
		return fmt.Sprintf("%s[%d]", baseAddr, int64(v))
	case int:
		return fmt.Sprintf("%s[%d]", baseAddr, v)
	case int64:
		return fmt.Sprintf("%s[%d]", baseAddr, v)
	default:
		return fmt.Sprintf("%s[%q]", baseAddr, fmt.Sprint(v))
	}
}

// parseNodeIDToTFAddress parses a Terraform/substate node ID into (module, type, name, indexKey).
func parseNodeIDToTFAddress(nodeID, fallbackType string) (module, resType, resName string, indexKey any) {
	raw := nodeID
	// Extract trailing [index_key] if present.
	if strings.HasSuffix(raw, "]") {
		if lb := strings.LastIndexByte(raw, '['); lb >= 0 {
			inside := raw[lb+1 : len(raw)-1]
			raw = raw[:lb]
			if len(inside) >= 2 && inside[0] == '"' && inside[len(inside)-1] == '"' {
				if uq, err := strconv.Unquote(inside); err == nil {
					indexKey = uq
				} else {
					indexKey = inside[1 : len(inside)-1]
				}
			} else if n, err := strconv.ParseInt(inside, 10, 64); err == nil {
				indexKey = n
			} else {
				indexKey = inside
			}
		}
	}

	// Split off leading module.<name>... chain if present.
	parts := strings.Split(raw, ".")
	i := 0
	var modParts []string
	for i+1 < len(parts) && parts[i] == "module" {
		modParts = append(modParts, "module", parts[i+1])
		i += 2
	}
	if len(modParts) > 0 {
		module = strings.Join(modParts, ".")
	}
	rem := parts[i:]

	if len(rem) == 2 && (fallbackType == "" || rem[0] == fallbackType) {
		return module, rem[0], rem[1], indexKey
	}
	if len(rem) >= 2 && fallbackType != "" && rem[0] == fallbackType {
		return module, rem[0], sanitizeTFIdent(strings.Join(rem[1:], "_")), indexKey
	}
	// Non-Terraform native node ID (e.g. "bp.payments.vpc"): keep TypeName and sanitize full ID into valid TF name.
	if fallbackType != "" {
		return module, fallbackType, sanitizeTFIdent(strings.Join(rem, "_")), indexKey
	}
	if len(rem) >= 2 {
		return module, rem[0], sanitizeTFIdent(strings.Join(rem[1:], "_")), indexKey
	}
	return module, "null_resource", sanitizeTFIdent(raw), indexKey
}

func sanitizeTFIdent(s string) string {
	var b strings.Builder
	for i, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9' && i > 0) || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return "res"
	}
	return out
}

func dedupSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
