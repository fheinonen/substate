package blueprint

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/fheinonen/substate/v2/internal/graph"
	"github.com/fheinonen/substate/v2/internal/oracle"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

// ParamSpec defines a single strictly typed input parameter with declarative validation rules.
type ParamSpec struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"` // "string" | "int" | "bool" | "list" | "map"
	Required    bool     `json:"required,omitempty"`
	Default     any      `json:"default,omitempty"`
	Description string   `json:"description,omitempty"`
	Enum        []string `json:"enum,omitempty"`      // allowed string values
	Min         *int     `json:"min,omitempty"`       // min value (int) or min length (string/list)
	Max         *int     `json:"max,omitempty"`       // max value (int) or max length (string/list)
	Pattern     string   `json:"pattern,omitempty"`   // regex validated on string values
	Format      string   `json:"format,omitempty"`    // "cidr" | "cidr_prefix"
	Sensitive   bool     `json:"sensitive,omitempty"` // redacted in events & UI
}

// AnnotationTemplate defines institutional memory or safety constraints stamped onto instantiated nodes.
type AnnotationTemplate struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Pinned bool   `json:"pinned,omitempty"`
}

// ResourceTemplate defines a parameterized resource (with optional When guard, CountParam, ForEachParam,
// and platform-locked attributes) inside a native Blueprint.
type ResourceTemplate struct {
	NodeIDTemplate string               `json:"node_id_template"`
	ProviderKey    string               `json:"provider_key"`
	TypeName       string               `json:"type_name"`
	AccountID      string               `json:"account_id,omitempty"`
	Region         string               `json:"region,omitempty"`
	When           string               `json:"when,omitempty"`           // e.g. "enable_flow_logs", "!disable_dns", "tier == prod"
	CountParam     string               `json:"count_param,omitempty"`    // int param expanding 0..N-1 with ${index}, ${index_plus_1}, ${az_letter}
	ForEachParam   string               `json:"for_each_param,omitempty"` // list or map param expanding with ${each_key}, ${each_value}
	ConfigTemplate map[string]any       `json:"config_template"`
	ExplicitDeps   []string             `json:"explicit_deps,omitempty"`
	LockedAttrs    []string             `json:"locked_attrs,omitempty"` // attributes non-overridable by agents via tx.patch & authoritative on upgrade
	Annotations    []AnnotationTemplate `json:"annotations,omitempty"`
}

// ModuleSource wraps an existing local or registry Terraform/OpenTofu module as a substate Blueprint,
// letting teams keep battle-tested Terraform modules while gaining substate's typed inputs,
// locked attributes, 3-way override merge, fleet canary upgrades, probes, and Mission Control view.
type ModuleSource struct {
	Kind           string              `json:"kind"`                      // "tfmodule"
	Source         string              `json:"source"`                    // local path (e.g. "./modules/vpc") or registry module source
	Tool           string              `json:"tool,omitempty"`            // "tofu" (default) | "terraform"
	ProviderKey    string              `json:"provider_key,omitempty"`    // e.g. "aws"
	ProviderConfig map[string]any      `json:"provider_config,omitempty"` // optional provider block config for module evaluation
	NodePrefix     string              `json:"node_prefix,omitempty"`     // defaults to "bp.<blueprint_id>.<instance>."
	VarMap         map[string]string   `json:"var_map,omitempty"`         // blueprint param -> tf module variable (defaults to 1:1)
	StaticVars     map[string]any      `json:"static_vars,omitempty"`     // platform-enforced fixed module variables
	LockedAttrs    map[string][]string `json:"locked_attrs,omitempty"`    // resource type (or "*") -> locked attribute names
	OutputMap      map[string]string   `json:"output_map,omitempty"`      // blueprint output -> "<resource_addr>.<attr>"
	EvaluatedJSON  string              `json:"evaluated_json,omitempty"`  // optional pre-evaluated `tofu show -json` (offline/deterministic mode)
}

// Spec is the full versioned definition of a Typed Infrastructure Graph Blueprint (native or tfmodule-backed).
type Spec struct {
	BlueprintID string                 `json:"blueprint_id"`
	Version     string                 `json:"version"`
	Description string                 `json:"description,omitempty"`
	Params      []ParamSpec            `json:"params,omitempty"`
	Source      *ModuleSource          `json:"source,omitempty"`    // nil = native zero-overhead blueprint; non-nil = Module-Backed Blueprint
	Resources   []ResourceTemplate     `json:"resources,omitempty"` // required for native blueprints
	Outputs     map[string]any         `json:"outputs,omitempty"`   // typed composable outputs (e.g. {"$ref": "aws_vpc.${name}", "attr": "id"})
	Invariants  []oracle.InvariantSpec `json:"invariants,omitempty"`
	Probes      []oracle.ProbeSpec     `json:"probes,omitempty"`
}

func intPtr(n int) *int { return &n }

// BuiltinBlueprints returns golden-path blueprints available out of the box (and overridable in DB).
func BuiltinBlueprints() []Spec {
	return []Spec{
		{
			BlueprintID: "private-vpc",
			Version:     "v1",
			Description: "Golden-path VPC with multi-AZ subnets, DNS hostnames, typed outputs, and pinned owner provenance",
			Params: []ParamSpec{
				{Name: "name", Type: "string", Required: true, Pattern: `^[a-z0-9][a-z0-9_-]{0,31}$`, Description: "Logical instance name"},
				{Name: "cidr_prefix", Type: "string", Default: "10.70", Format: "cidr_prefix", Description: "First two IPv4 octets (e.g. 10.70 -> 10.70.0.0/16)"},
				{Name: "subnet_count", Type: "int", Default: 2, Min: intPtr(1), Max: intPtr(6), Description: "Number of AZ subnets to create (1..6)"},
				{Name: "region", Type: "string", Default: "us-east-1", Description: "Target AWS region"},
				{Name: "account_id", Type: "string", Default: "000000000000", Description: "Target AWS account ID"},
				{Name: "owner", Type: "string", Default: "platform-team", Description: "Owning team"},
			},
			Resources: []ResourceTemplate{
				{
					NodeIDTemplate: "aws_vpc.${name}",
					ProviderKey:    "aws",
					TypeName:       "aws_vpc",
					AccountID:      "${account_id}",
					Region:         "${region}",
					ConfigTemplate: map[string]any{
						"cidr_block":           "${cidr_prefix}.0.0/16",
						"enable_dns_hostnames": true,
						"enable_dns_support":   true,
						"tags": map[string]any{
							"Name":      "${name}-vpc",
							"Owner":     "${owner}",
							"Blueprint": "private-vpc@v1",
						},
					},
					Annotations: []AnnotationTemplate{
						{Key: "owner", Value: "${owner}", Pinned: false},
						{Key: "constraint", Value: "core_network_vpc", Pinned: true},
					},
				},
				{
					NodeIDTemplate: "aws_subnet.${name}_${index}",
					ProviderKey:    "aws",
					TypeName:       "aws_subnet",
					AccountID:      "${account_id}",
					Region:         "${region}",
					CountParam:     "subnet_count",
					ConfigTemplate: map[string]any{
						"vpc_id":            map[string]any{"$ref": "aws_vpc.${name}", "attr": "id"},
						"cidr_block":        "${cidr_prefix}.${index_plus_1}.0/24",
						"availability_zone": "${region}${az_letter}",
						"tags": map[string]any{
							"Name":      "${name}-subnet-${az_letter}",
							"Owner":     "${owner}",
							"Blueprint": "private-vpc@v1",
						},
					},
					Annotations: []AnnotationTemplate{
						{Key: "owner", Value: "${owner}", Pinned: false},
					},
				},
			},
			Outputs: map[string]any{
				"vpc_id":     map[string]any{"$ref": "aws_vpc.${name}", "attr": "id"},
				"cidr_block": "${cidr_prefix}.0.0/16",
			},
		},
		{
			BlueprintID: "private-vpc",
			Version:     "v2",
			Description: "Upgraded golden-path VPC v2 enforcing FlowLogsPolicy=required and ManagedBy governance tags",
			Params: []ParamSpec{
				{Name: "name", Type: "string", Required: true, Pattern: `^[a-z0-9][a-z0-9_-]{0,31}$`, Description: "Logical instance name"},
				{Name: "cidr_prefix", Type: "string", Default: "10.70", Format: "cidr_prefix", Description: "First two IPv4 octets"},
				{Name: "subnet_count", Type: "int", Default: 2, Min: intPtr(1), Max: intPtr(6), Description: "Number of AZ subnets (1..6)"},
				{Name: "region", Type: "string", Default: "us-east-1", Description: "Target AWS region"},
				{Name: "account_id", Type: "string", Default: "000000000000", Description: "Target AWS account ID"},
				{Name: "owner", Type: "string", Default: "platform-team", Description: "Owning team"},
			},
			Resources: []ResourceTemplate{
				{
					NodeIDTemplate: "aws_vpc.${name}",
					ProviderKey:    "aws",
					TypeName:       "aws_vpc",
					AccountID:      "${account_id}",
					Region:         "${region}",
					ConfigTemplate: map[string]any{
						"cidr_block":           "${cidr_prefix}.0.0/16",
						"enable_dns_hostnames": true,
						"enable_dns_support":   true,
						"tags": map[string]any{
							"Name":           "${name}-vpc",
							"Owner":          "${owner}",
							"Blueprint":      "private-vpc@v2",
							"FlowLogsPolicy": "required",
						},
					},
					Annotations: []AnnotationTemplate{
						{Key: "owner", Value: "${owner}", Pinned: false},
						{Key: "constraint", Value: "core_network_vpc", Pinned: true},
					},
				},
				{
					NodeIDTemplate: "aws_subnet.${name}_${index}",
					ProviderKey:    "aws",
					TypeName:       "aws_subnet",
					AccountID:      "${account_id}",
					Region:         "${region}",
					CountParam:     "subnet_count",
					ConfigTemplate: map[string]any{
						"vpc_id":            map[string]any{"$ref": "aws_vpc.${name}", "attr": "id"},
						"cidr_block":        "${cidr_prefix}.${index_plus_1}.0/24",
						"availability_zone": "${region}${az_letter}",
						"tags": map[string]any{
							"Name":           "${name}-subnet-${az_letter}",
							"Owner":          "${owner}",
							"Blueprint":      "private-vpc@v2",
							"FlowLogsPolicy": "required",
						},
					},
					Annotations: []AnnotationTemplate{
						{Key: "owner", Value: "${owner}", Pinned: false},
					},
				},
			},
			Outputs: map[string]any{
				"vpc_id":     map[string]any{"$ref": "aws_vpc.${name}", "attr": "id"},
				"cidr_block": "${cidr_prefix}.0.0/16",
			},
		},
		{
			BlueprintID: "secure-ssm-service",
			Version:     "v1",
			Description: "Encrypted KMS key (pinned do_not_delete) + SecureString SSM parameter (type locked) with convergence probe",
			Params: []ParamSpec{
				{Name: "name", Type: "string", Required: true, Description: "Service name"},
				{Name: "param_path", Type: "string", Required: true, Pattern: `^/`, Description: "SSM parameter path (e.g. /svc/api-key)"},
				{Name: "secret_value", Type: "string", Required: true, Sensitive: true, Description: "Secret value stored as SecureString"},
				{Name: "region", Type: "string", Default: "us-east-1"},
				{Name: "account_id", Type: "string", Default: "000000000000"},
			},
			Resources: []ResourceTemplate{
				{
					NodeIDTemplate: "aws_kms_key.${name}",
					ProviderKey:    "aws",
					TypeName:       "aws_kms_key",
					AccountID:      "${account_id}",
					Region:         "${region}",
					ConfigTemplate: map[string]any{
						"description": "KMS key for ${name} (managed by secure-ssm-service@v1)",
					},
					Annotations: []AnnotationTemplate{
						{Key: "constraint", Value: "do_not_delete", Pinned: true},
					},
				},
				{
					NodeIDTemplate: "aws_ssm_parameter.${name}",
					ProviderKey:    "aws",
					TypeName:       "aws_ssm_parameter",
					AccountID:      "${account_id}",
					Region:         "${region}",
					ConfigTemplate: map[string]any{
						"name":  "${param_path}",
						"type":  "SecureString",
						"value": "${secret_value}",
					},
					LockedAttrs:  []string{"type"},
					ExplicitDeps: []string{"aws_kms_key.${name}"},
				},
			},
			Outputs: map[string]any{
				"kms_key_id": map[string]any{"$ref": "aws_kms_key.${name}", "attr": "id"},
				"param_name": "${param_path}",
			},
			Probes: []oracle.ProbeSpec{
				{Name: "ssm-exists", Kind: "read_exists", NodeID: "aws_ssm_parameter.${name}"},
			},
		},
	}
}

// Register saves a custom versioned Blueprint (native or tfmodule-backed) into the GraphStore.
func Register(ctx context.Context, eng *tx.Engine, spec Spec, updatedBy string) (*store.BlueprintRecord, error) {
	isTFMod := spec.Source != nil && strings.EqualFold(spec.Source.Kind, "tfmodule")
	if spec.BlueprintID == "" || spec.Version == "" || (!isTFMod && len(spec.Resources) == 0) {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "blueprint_id, version, and either resources or source(kind=tfmodule) are required", false, "provide valid blueprint spec", nil)
	}
	if isTFMod && strings.TrimSpace(spec.Source.Source) == "" && strings.TrimSpace(spec.Source.EvaluatedJSON) == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "tfmodule blueprint requires source.source (or source.evaluated_json)", false, "specify module path or registry source", nil)
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	rec := &store.BlueprintRecord{
		BlueprintID: spec.BlueprintID,
		Version:     spec.Version,
		Description: spec.Description,
		SpecJSON:    string(raw),
		UpdatedBy:   updatedBy,
		UpdatedAt:   eng.Now(),
	}
	if err := eng.Store.UpsertBlueprint(ctx, rec); err != nil {
		return nil, err
	}
	eng.EmitEvent(ctx, store.AuditEvent{
		Kind:    "blueprint.registered",
		Actor:   updatedBy,
		Summary: fmt.Sprintf("registered blueprint %s@%s (%s)", spec.BlueprintID, spec.Version, specKindLabel(spec)),
		Payload: map[string]any{"blueprint_id": spec.BlueprintID, "version": spec.Version, "kind": specKindLabel(spec)},
	})
	return rec, nil
}

func specKindLabel(sp Spec) string {
	if sp.Source != nil && strings.EqualFold(sp.Source.Kind, "tfmodule") {
		return "tfmodule:" + sp.Source.Source
	}
	return "native"
}

// List returns all built-in and DB-registered blueprints (DB overrides built-ins of the same id@version).
func List(ctx context.Context, eng *tx.Engine) ([]Spec, error) {
	byKey := make(map[string]Spec)
	for _, b := range BuiltinBlueprints() {
		byKey[b.BlueprintID+"@"+b.Version] = b
	}
	recs, err := eng.Store.ListBlueprints(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		var sp Spec
		if err := json.Unmarshal([]byte(r.SpecJSON), &sp); err == nil {
			byKey[sp.BlueprintID+"@"+sp.Version] = sp
		}
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Spec, 0, len(keys))
	for _, k := range keys {
		out = append(out, byKey[k])
	}
	return out, nil
}

// Describe returns a single Blueprint's full typed contract (params, validators, outputs, locked attrs, probes).
func Describe(ctx context.Context, eng *tx.Engine, blueprintID, version string) (*Spec, error) {
	if blueprintID == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "blueprint_id is required", false, "provide blueprint_id", nil)
	}
	if version == "" {
		// Pick latest version if omitted.
		all, err := List(ctx, eng)
		if err != nil {
			return nil, err
		}
		var latest *Spec
		for i := range all {
			if all[i].BlueprintID == blueprintID {
				cp := all[i]
				latest = &cp
			}
		}
		if latest == nil {
			return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("blueprint %q not found", blueprintID), false, "call blueprint.list to see available blueprints", nil)
		}
		return latest, nil
	}
	return resolveSpec(ctx, eng, blueprintID, version)
}

func resolveSpec(ctx context.Context, eng *tx.Engine, id, version string) (*Spec, error) {
	if rec, err := eng.Store.GetBlueprint(ctx, id, version); err == nil && rec != nil {
		var sp Spec
		if err := json.Unmarshal([]byte(rec.SpecJSON), &sp); err != nil {
			return nil, err
		}
		return &sp, nil
	}
	for _, b := range BuiltinBlueprints() {
		if b.BlueprintID == id && b.Version == version {
			cp := b
			return &cp, nil
		}
	}
	return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("blueprint %s@%s not found", id, version), false, "call blueprint.list to see available blueprints", nil)
}

// InstanceView enriches a stored BlueprintInstance with live compliance, latest version, and drift counts.
type InstanceView struct {
	store.BlueprintInstance
	Kind          string         `json:"kind"` // "native" | "tfmodule"
	LatestVersion string         `json:"latest_version,omitempty"`
	Outdated      bool           `json:"outdated"`
	DriftedNodes  int            `json:"drifted_nodes"`
	LiveNodeCount int            `json:"live_node_count"`
	NodeStatuses  map[string]int `json:"node_statuses,omitempty"`
}

// ListInstances returns all deployed Blueprint instances enriched with live compliance and version status.
func ListInstances(ctx context.Context, eng *tx.Engine, blueprintID string) ([]InstanceView, error) {
	rawInsts, err := eng.Store.ListBlueprintInstances(ctx, blueprintID)
	if err != nil {
		return nil, err
	}
	allSpecs, err := List(ctx, eng)
	if err != nil {
		return nil, err
	}
	latestVer := make(map[string]string)
	specKind := make(map[string]string)
	specSensParams := make(map[string]map[string]bool)
	for _, sp := range allSpecs {
		latestVer[sp.BlueprintID] = sp.Version
		if sp.Source != nil && strings.EqualFold(sp.Source.Kind, "tfmodule") {
			specKind[sp.BlueprintID+"@"+sp.Version] = "tfmodule"
		} else {
			specKind[sp.BlueprintID+"@"+sp.Version] = "native"
		}
		for _, p := range sp.Params {
			if p.Sensitive {
				if specSensParams[sp.BlueprintID+"@"+sp.Version] == nil {
					specSensParams[sp.BlueprintID+"@"+sp.Version] = map[string]bool{}
				}
				specSensParams[sp.BlueprintID+"@"+sp.Version][p.Name] = true
			}
		}
	}

	allNodes, err := eng.Store.ListNodes(ctx, store.NodeFilter{})
	if err != nil {
		return nil, err
	}
	nodeByID := make(map[string]*store.Node, len(allNodes))
	for _, n := range allNodes {
		nodeByID[n.NodeID] = n
	}

	out := make([]InstanceView, 0, len(rawInsts))
	for _, inst := range rawInsts {
		// Mask sensitive blueprint parameters before returning views!
		maskedParams := provider.DeepCloneMap(inst.Params)
		if sensSet := specSensParams[inst.BlueprintID+"@"+inst.Version]; len(sensSet) > 0 && maskedParams != nil {
			for k := range sensSet {
				if _, ok := maskedParams[k]; ok {
					maskedParams[k] = "(sensitive value)"
				}
			}
		}
		inst.Params = maskedParams
		inst.RenderedBase = nil // omit large internal 3-way base snapshot from summary listings

		statuses := map[string]int{}
		drifted := 0
		liveCount := 0
		for _, nid := range inst.NodeIDs {
			if n, ok := nodeByID[nid]; ok {
				liveCount++
				statuses[string(n.Status)]++
				if n.Status == store.StatusDrifted {
					drifted++
				}
			} else {
				statuses["PENDING"]++
			}
		}
		lv := latestVer[inst.BlueprintID]
		k := specKind[inst.BlueprintID+"@"+inst.Version]
		if k == "" {
			k = "native"
		}
		out = append(out, InstanceView{
			BlueprintInstance: inst,
			Kind:              k,
			LatestVersion:     lv,
			Outdated:          lv != "" && lv != inst.Version && inst.Status == "ACTIVE",
			DriftedNodes:      drifted,
			LiveNodeCount:     liveCount,
			NodeStatuses:      statuses,
		})
	}
	return out, nil
}

type InstantiateReq struct {
	TxID        string         `json:"tx_id,omitempty"`
	AgentID     string         `json:"agent_id,omitempty"`
	BlueprintID string         `json:"blueprint_id"`
	Version     string         `json:"version"`
	Instance    string         `json:"instance,omitempty"` // defaults to params["name"]
	Params      map[string]any `json:"params"`
}

type InstantiateResult struct {
	TxID               string                 `json:"tx_id"`
	BlueprintID        string                 `json:"blueprint_id"`
	Version            string                 `json:"version"`
	Instance           string                 `json:"instance"`
	Kind               string                 `json:"kind"` // "native" | "tfmodule"
	NodesPatched       []string               `json:"nodes_patched"`
	PrunedNodes        []string               `json:"pruned_nodes,omitempty"`
	PreservedOverrides map[string][]string    `json:"preserved_overrides,omitempty"` // node_id -> preserved non-locked attrs
	Outputs            map[string]any         `json:"outputs,omitempty"`
	Invariants         []oracle.InvariantSpec `json:"invariants,omitempty"`
	Probes             []oracle.ProbeSpec     `json:"probes,omitempty"`
}

// renderedNode is the intermediate representation produced by either native or tfmodule expansion.
type renderedNode struct {
	NodeID       string
	AccountID    string
	Region       string
	ProviderKey  string
	TypeName     string
	Config       map[string]any
	ExplicitDeps []string
	LockedAttrs  []string
	Annotations  []AnnotationTemplate
}

// Instantiate validates typed params, resolves cross-blueprint outputs, expands a native or tfmodule-backed
// Blueprint into schema-validated CoW patches (performing 3-way override merge & pruning if re-instantiating
// an existing instance), and records the first-class BlueprintInstance in GraphStore.
func Instantiate(ctx context.Context, eng *tx.Engine, req InstantiateReq) (*InstantiateResult, error) {
	sp, err := resolveSpec(ctx, eng, req.BlueprintID, req.Version)
	if err != nil {
		return nil, err
	}
	resolvedParams, err := validateAndBindParams(sp.Params, req.Params)
	if err != nil {
		return nil, err
	}

	instance := req.Instance
	if instance == "" {
		if n, ok := resolvedParams["name"].(string); ok && n != "" {
			instance = n
		} else {
			instance = "default"
		}
	}

	txID := req.TxID
	if txID == "" {
		agent := req.AgentID
		if agent == "" {
			agent = "blueprint-agent"
		}
		beg, err := eng.Begin(ctx, tx.BeginReq{
			AgentID:     agent,
			Description: fmt.Sprintf("instantiate blueprint %s@%s (%s)", sp.BlueprintID, sp.Version, instance),
		})
		if err != nil {
			return nil, err
		}
		txID = beg.Branch.TxID
	}

	// Check if an existing instance exists so we can perform 3-way override-preserving merge & removed-node pruning!
	priorInst, err := eng.Store.GetBlueprintInstance(ctx, sp.BlueprintID, instance)
	if err != nil {
		return nil, err
	}

	var expanded []renderedNode
	var outputs map[string]any
	kind := "native"
	if sp.Source != nil && strings.EqualFold(sp.Source.Kind, "tfmodule") {
		kind = "tfmodule"
		expanded, outputs, err = expandTFModuleBlueprint(ctx, eng, sp, instance, resolvedParams)
		if err != nil {
			return nil, err
		}
	} else {
		expanded, outputs, err = expandNativeBlueprint(ctx, eng, sp, resolvedParams)
		if err != nil {
			return nil, err
		}
	}

	paramsJSON, _ := json.Marshal(resolvedParams)
	author := req.AgentID
	if author == "" {
		author = "blueprint:" + sp.BlueprintID
	}

	var patched []string
	newNodeSet := make(map[string]bool, len(expanded))
	renderedBase := make(map[string]map[string]any, len(expanded))
	lockedByNode := make(map[string][]string)
	preservedOverrides := make(map[string][]string)

	for _, rn := range expanded {
		newNodeSet[rn.NodeID] = true
		// Save clean blueprint-rendered base config BEFORE 3-way merge so future upgrades know what the blueprint emitted.
		renderedBase[rn.NodeID] = provider.DeepCloneMap(rn.Config)
		if len(rn.LockedAttrs) > 0 {
			lockedByNode[rn.NodeID] = append([]string(nil), rn.LockedAttrs...)
		}

		finalCfg := provider.DeepCloneMap(rn.Config)
		if priorInst != nil {
			if curNode, gerr := eng.Store.GetNode(ctx, rn.NodeID); gerr == nil && curNode != nil && curNode.DesiredConfig != nil {
				oldBase := priorInst.RenderedBase[rn.NodeID]
				merged, preserved := mergeBlueprintOverrides(oldBase, curNode.DesiredConfig, finalCfg, rn.LockedAttrs)
				finalCfg = merged
				if len(preserved) > 0 {
					preservedOverrides[rn.NodeID] = preserved
				}
			}
		}

		if _, err := eng.Patch(ctx, tx.PatchReq{
			TxID:                     txID,
			Op:                       store.PatchUpsert,
			NodeID:                   rn.NodeID,
			AccountID:                rn.AccountID,
			Region:                   rn.Region,
			ProviderKey:              rn.ProviderKey,
			TypeName:                 rn.TypeName,
			Config:                   finalCfg,
			ExplicitDeps:             rn.ExplicitDeps,
			AllowBlueprintLockUpdate: true,
		}); err != nil {
			return nil, err
		}
		patched = append(patched, rn.NodeID)

		// Stamp blueprint provenance, locked attribute guards, and pinned annotations onto the node.
		_, _ = eng.AnnotateNode(ctx, tx.AnnotateReq{
			NodeID: rn.NodeID, Key: "blueprint", Value: sp.BlueprintID + "@" + sp.Version, Pinned: false, Author: author,
		})
		_, _ = eng.AnnotateNode(ctx, tx.AnnotateReq{
			NodeID: rn.NodeID, Key: "blueprint_instance", Value: instance, Pinned: false, Author: author,
		})
		_, _ = eng.AnnotateNode(ctx, tx.AnnotateReq{
			NodeID: rn.NodeID, Key: "blueprint_params", Value: string(paramsJSON), Pinned: false, Author: author,
		})
		for _, lockedAttr := range rn.LockedAttrs {
			_, _ = eng.AnnotateNode(ctx, tx.AnnotateReq{
				NodeID: rn.NodeID,
				Key:    "lock:" + lockedAttr,
				Value:  sp.BlueprintID + "@" + sp.Version + "/" + instance,
				Pinned: true,
				Author: author,
			})
			// Also stamp `require:<attr>=<val>` for scalar locked attrs so drift triage auto-heals security regressions!
			if val, ok := rn.Config[lockedAttr]; ok && isSimpleScalar(val) {
				_, _ = eng.AnnotateNode(ctx, tx.AnnotateReq{
					NodeID: rn.NodeID,
					Key:    "require:" + lockedAttr,
					Value:  fmt.Sprint(val),
					Pinned: true,
					Author: author,
				})
			}
		}
		for _, ann := range rn.Annotations {
			_, _ = eng.AnnotateNode(ctx, tx.AnnotateReq{
				NodeID: rn.NodeID, Key: ann.Key, Value: ann.Value, Pinned: ann.Pinned, Author: author,
			})
		}
	}

	// Prune nodes that belonged to the prior instance but are no longer emitted (e.g. count shrank or `when` toggled false).
	var pruned []string
	if priorInst != nil {
		for _, oldID := range priorInst.NodeIDs {
			if !newNodeSet[oldID] {
				if cur, _ := eng.Store.GetNode(ctx, oldID); cur != nil {
					if _, err := eng.Patch(ctx, tx.PatchReq{
						TxID:   txID,
						Op:     store.PatchDelete,
						NodeID: oldID,
					}); err != nil {
						return nil, err
					}
					pruned = append(pruned, oldID)
				}
			}
		}
		sort.Strings(pruned)
	}

	// Persist/update the first-class BlueprintInstance record.
	now := eng.Now()
	createdAt := now
	if priorInst != nil && priorInst.CreatedAt > 0 {
		createdAt = priorInst.CreatedAt
	}
	instRec := &store.BlueprintInstance{
		InstanceKey:  sp.BlueprintID + "/" + instance,
		BlueprintID:  sp.BlueprintID,
		Instance:     instance,
		Version:      sp.Version,
		Params:       resolvedParams,
		NodeIDs:      patched,
		Outputs:      outputs,
		RenderedBase: renderedBase,
		LockedAttrs:  lockedByNode,
		Status:       "ACTIVE",
		UpdatedBy:    author,
		CreatedAt:    createdAt,
		UpdatedAt:    now,
	}
	if err := eng.Store.UpsertBlueprintInstance(ctx, instRec); err != nil {
		return nil, err
	}

	eng.EmitEvent(ctx, store.AuditEvent{
		Kind:    "blueprint.instantiate",
		Actor:   author,
		TxID:    txID,
		Summary: fmt.Sprintf("instantiated %s@%s/%s (%s: %d node(s), %d pruned)", sp.BlueprintID, sp.Version, instance, kind, len(patched), len(pruned)),
		Payload: map[string]any{
			"blueprint_id":        sp.BlueprintID,
			"version":             sp.Version,
			"instance":            instance,
			"kind":                kind,
			"nodes_patched":       patched,
			"pruned_nodes":        pruned,
			"preserved_overrides": preservedOverrides,
		},
	})

	// Render template vars on invariants & probes.
	baseVars := paramsToStringMap(resolvedParams)
	invs := make([]oracle.InvariantSpec, len(sp.Invariants))
	for i, inv := range sp.Invariants {
		inv.NodeID = substString(inv.NodeID, baseVars)
		invs[i] = inv
	}
	probes := make([]oracle.ProbeSpec, len(sp.Probes))
	for i, pr := range sp.Probes {
		pr.NodeID = substString(pr.NodeID, baseVars)
		probes[i] = pr
	}

	if len(preservedOverrides) == 0 {
		preservedOverrides = nil
	}
	return &InstantiateResult{
		TxID:               txID,
		BlueprintID:        sp.BlueprintID,
		Version:            sp.Version,
		Instance:           instance,
		Kind:               kind,
		NodesPatched:       patched,
		PrunedNodes:        pruned,
		PreservedOverrides: preservedOverrides,
		Outputs:            outputs,
		Invariants:         invs,
		Probes:             probes,
	}, nil
}

// ReconfigureReq updates parameters on an existing BlueprintInstance (merging ParamPatch onto stored params),
// re-expanding into a CoW branch with 3-way override preservation and automatic pruning of removed nodes.
type ReconfigureReq struct {
	TxID        string         `json:"tx_id,omitempty"`
	AgentID     string         `json:"agent_id,omitempty"`
	BlueprintID string         `json:"blueprint_id"`
	Instance    string         `json:"instance"`
	Version     string         `json:"version,omitempty"` // optional: keep current version if empty
	ParamPatch  map[string]any `json:"param_patch"`
}

func Reconfigure(ctx context.Context, eng *tx.Engine, req ReconfigureReq) (*InstantiateResult, error) {
	if req.BlueprintID == "" || req.Instance == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "blueprint_id and instance are required", false, "provide blueprint_id and instance", nil)
	}
	cur, err := eng.Store.GetBlueprintInstance(ctx, req.BlueprintID, req.Instance)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("blueprint instance %s/%s not found", req.BlueprintID, req.Instance), false, "call blueprint.instances to list deployed instances", nil)
	}
	ver := req.Version
	if ver == "" {
		ver = cur.Version
	}
	mergedParams := provider.DeepCloneMap(cur.Params)
	if mergedParams == nil {
		mergedParams = map[string]any{}
	}
	for k, v := range req.ParamPatch {
		mergedParams[k] = v
	}
	return Instantiate(ctx, eng, InstantiateReq{
		TxID:        req.TxID,
		AgentID:     req.AgentID,
		BlueprintID: req.BlueprintID,
		Version:     ver,
		Instance:    req.Instance,
		Params:      mergedParams,
	})
}

// DestroyReq stages full reverse-DAG deletion of a BlueprintInstance inside a CoW branch
// (still subject to policy, approval gates, and pinned do_not_delete constraints!).
type DestroyReq struct {
	TxID        string `json:"tx_id,omitempty"`
	AgentID     string `json:"agent_id,omitempty"`
	BlueprintID string `json:"blueprint_id"`
	Instance    string `json:"instance"`
}

type DestroyResult struct {
	TxID         string              `json:"tx_id"`
	BlueprintID  string              `json:"blueprint_id"`
	Instance     string              `json:"instance"`
	NodesDeleted []string            `json:"nodes_deleted"`
	Impact       *graph.ImpactResult `json:"impact,omitempty"`
}

func Destroy(ctx context.Context, eng *tx.Engine, req DestroyReq) (*DestroyResult, error) {
	if req.BlueprintID == "" || req.Instance == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "blueprint_id and instance are required", false, "provide blueprint_id and instance", nil)
	}
	cur, err := eng.Store.GetBlueprintInstance(ctx, req.BlueprintID, req.Instance)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("blueprint instance %s/%s not found", req.BlueprintID, req.Instance), false, "call blueprint.instances to list active instances", nil)
	}
	txID := req.TxID
	agent := req.AgentID
	if agent == "" {
		agent = "blueprint-destroyer"
	}
	if txID == "" {
		beg, err := eng.Begin(ctx, tx.BeginReq{
			AgentID:     agent,
			Description: fmt.Sprintf("destroy blueprint %s@%s (%s)", cur.BlueprintID, cur.Version, cur.Instance),
		})
		if err != nil {
			return nil, err
		}
		txID = beg.Branch.TxID
	}

	impact, _ := eng.Impact(ctx, cur.NodeIDs)
	var deleted []string
	for _, nid := range cur.NodeIDs {
		if n, _ := eng.Store.GetNode(ctx, nid); n != nil {
			if _, err := eng.Patch(ctx, tx.PatchReq{
				TxID:   txID,
				Op:     store.PatchDelete,
				NodeID: nid,
			}); err != nil {
				return nil, err
			}
			deleted = append(deleted, nid)
		}
	}
	cur.Status = "DESTROYING"
	cur.UpdatedBy = agent
	cur.UpdatedAt = eng.Now()
	_ = eng.Store.UpsertBlueprintInstance(ctx, cur)

	eng.EmitEvent(ctx, store.AuditEvent{
		Kind:     "blueprint.destroy",
		Severity: "warn",
		Actor:    agent,
		TxID:     txID,
		Summary:  fmt.Sprintf("staged destroy of %s@%s/%s (%d node(s))", cur.BlueprintID, cur.Version, cur.Instance, len(deleted)),
		Payload:  map[string]any{"blueprint_id": cur.BlueprintID, "instance": cur.Instance, "nodes_deleted": deleted},
	})

	return &DestroyResult{
		TxID:         txID,
		BlueprintID:  cur.BlueprintID,
		Instance:     cur.Instance,
		NodesDeleted: deleted,
		Impact:       impact,
	}, nil
}

type UpgradeReq struct {
	TxID        string   `json:"tx_id,omitempty"`
	AgentID     string   `json:"agent_id,omitempty"`
	BlueprintID string   `json:"blueprint_id"`
	FromVersion string   `json:"from_version"`
	ToVersion   string   `json:"to_version"`
	Instances   []string `json:"instances,omitempty"` // optional subset filter for staged canary waves
}

type UpgradeResult struct {
	TxID               string              `json:"tx_id"`
	BlueprintID        string              `json:"blueprint_id"`
	FromVersion        string              `json:"from_version"`
	ToVersion          string              `json:"to_version"`
	InstancesUpgraded  []string            `json:"instances_upgraded"`
	NodesPatched       []string            `json:"nodes_patched"`
	PrunedNodes        []string            `json:"pruned_nodes,omitempty"`
	PreservedOverrides map[string][]string `json:"preserved_overrides,omitempty"`
}

// Upgrade finds deployed instances at <from_version> (via first-class blueprint_instances with annotation fallback)
// and re-expands them using <to_version> inside a single CoW branch with 3-way override preservation.
func Upgrade(ctx context.Context, eng *tx.Engine, req UpgradeReq) (*UpgradeResult, error) {
	if req.BlueprintID == "" || req.FromVersion == "" || req.ToVersion == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "blueprint_id, from_version, and to_version are required", false, "provide blueprint upgrade coordinates", nil)
	}
	if _, err := resolveSpec(ctx, eng, req.BlueprintID, req.ToVersion); err != nil {
		return nil, err
	}

	filterSet := make(map[string]bool, len(req.Instances))
	for _, inst := range req.Instances {
		if inst != "" {
			filterSet[inst] = true
		}
	}

	instances := make(map[string]map[string]any)
	storedInsts, err := eng.Store.ListBlueprintInstances(ctx, req.BlueprintID)
	if err != nil {
		return nil, err
	}
	for _, si := range storedInsts {
		if si.Status == "DESTROYED" || si.Version != req.FromVersion {
			continue
		}
		if len(filterSet) > 0 && !filterSet[si.Instance] {
			continue
		}
		instances[si.Instance] = si.Params
	}

	// Fallback to legacy node annotations if an instance was created before blueprint_instances existed.
	if len(instances) == 0 {
		anns, err := eng.Store.ListAnnotations(ctx, nil)
		if err != nil {
			return nil, err
		}
		byNode := make(map[string]map[string]string)
		for _, a := range anns {
			if byNode[a.NodeID] == nil {
				byNode[a.NodeID] = make(map[string]string)
			}
			byNode[a.NodeID][a.Key] = a.Value
		}
		targetTag := req.BlueprintID + "@" + req.FromVersion
		for _, kv := range byNode {
			if kv["blueprint"] != targetTag {
				continue
			}
			inst := kv["blueprint_instance"]
			if inst == "" {
				inst = "default"
			}
			if len(filterSet) > 0 && !filterSet[inst] {
				continue
			}
			if _, seen := instances[inst]; seen {
				continue
			}
			var params map[string]any
			_ = json.Unmarshal([]byte(kv["blueprint_params"]), &params)
			instances[inst] = params
		}
	}
	if len(instances) == 0 {
		return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("no tracked instances found for %s@%s", req.BlueprintID, req.FromVersion), false, "verify deployed blueprint versions via blueprint.instances", nil)
	}

	txID := req.TxID
	if txID == "" {
		agent := req.AgentID
		if agent == "" {
			agent = "blueprint-upgrader"
		}
		beg, err := eng.Begin(ctx, tx.BeginReq{
			AgentID:     agent,
			Description: fmt.Sprintf("upgrade blueprint %s %s -> %s (%d instance(s))", req.BlueprintID, req.FromVersion, req.ToVersion, len(instances)),
		})
		if err != nil {
			return nil, err
		}
		txID = beg.Branch.TxID
	}

	instNames := make([]string, 0, len(instances))
	for name := range instances {
		instNames = append(instNames, name)
	}
	sort.Strings(instNames)

	res := &UpgradeResult{
		TxID:               txID,
		BlueprintID:        req.BlueprintID,
		FromVersion:        req.FromVersion,
		ToVersion:          req.ToVersion,
		InstancesUpgraded:  instNames,
		PreservedOverrides: make(map[string][]string),
	}
	for _, instName := range instNames {
		ir, err := Instantiate(ctx, eng, InstantiateReq{
			TxID:        txID,
			AgentID:     req.AgentID,
			BlueprintID: req.BlueprintID,
			Version:     req.ToVersion,
			Instance:    instName,
			Params:      instances[instName],
		})
		if err != nil {
			return nil, err
		}
		res.NodesPatched = append(res.NodesPatched, ir.NodesPatched...)
		res.PrunedNodes = append(res.PrunedNodes, ir.PrunedNodes...)
		for nid, attrs := range ir.PreservedOverrides {
			res.PreservedOverrides[nid] = attrs
		}
	}
	if len(res.PreservedOverrides) == 0 {
		res.PreservedOverrides = nil
	}
	return res, nil
}

// --- Native Blueprint Expansion (When, CountParam, ForEachParam, Outputs, $blueprint Composition) ---

func expandNativeBlueprint(ctx context.Context, eng *tx.Engine, sp *Spec, resolvedParams map[string]any) ([]renderedNode, map[string]any, error) {
	var out []renderedNode

	for _, rt := range sp.Resources {
		if !evalWhen(rt.When, resolvedParams) {
			continue
		}

		type iterItem struct {
			idx       int
			eachKey   string
			eachValue string
		}
		var items []iterItem

		switch {
		case rt.ForEachParam != "":
			raw := resolvedParams[rt.ForEachParam]
			switch tv := raw.(type) {
			case []any:
				for i, item := range tv {
					items = append(items, iterItem{idx: i, eachKey: strconv.Itoa(i), eachValue: fmt.Sprint(item)})
				}
			case []string:
				for i, item := range tv {
					items = append(items, iterItem{idx: i, eachKey: strconv.Itoa(i), eachValue: item})
				}
			case map[string]any:
				keys := make([]string, 0, len(tv))
				for k := range tv {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for i, k := range keys {
					items = append(items, iterItem{idx: i, eachKey: k, eachValue: fmt.Sprint(tv[k])})
				}
			case nil:
				// empty for_each -> 0 resources
			default:
				return nil, nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("for_each_param %q must be a list or map, got %T", rt.ForEachParam, raw), false, "pass a JSON array or object", nil)
			}
		case rt.CountParam != "":
			c, err := toInt(resolvedParams[rt.CountParam])
			if err != nil || c < 0 || c > 64 {
				return nil, nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("invalid count_param %q=%v", rt.CountParam, resolvedParams[rt.CountParam]), false, "provide an integer between 0 and 64", nil)
			}
			for i := 0; i < c; i++ {
				items = append(items, iterItem{idx: i, eachKey: strconv.Itoa(i), eachValue: strconv.Itoa(i)})
			}
		default:
			items = []iterItem{{idx: 0, eachKey: "0", eachValue: "0"}}
		}

		for _, it := range items {
			vars := paramsToStringMap(resolvedParams)
			vars["index"] = strconv.Itoa(it.idx)
			vars["index_plus_1"] = strconv.Itoa(it.idx + 1)
			vars["az_letter"] = string(rune('a' + (it.idx % 6)))
			vars["each_key"] = it.eachKey
			vars["each_value"] = it.eachValue

			nodeID := substString(rt.NodeIDTemplate, vars)
			cfg := substMap(rt.ConfigTemplate, vars)
			cfg, err := resolveBlueprintRefs(ctx, eng, cfg)
			if err != nil {
				return nil, nil, err
			}
			deps := make([]string, len(rt.ExplicitDeps))
			for i, d := range rt.ExplicitDeps {
				deps[i] = substString(d, vars)
			}
			anns := make([]AnnotationTemplate, len(rt.Annotations))
			for i, a := range rt.Annotations {
				anns[i] = AnnotationTemplate{
					Key:    substString(a.Key, vars),
					Value:  substString(a.Value, vars),
					Pinned: a.Pinned,
				}
			}
			out = append(out, renderedNode{
				NodeID:       nodeID,
				AccountID:    substString(rt.AccountID, vars),
				Region:       substString(rt.Region, vars),
				ProviderKey:  substString(rt.ProviderKey, vars),
				TypeName:     substString(rt.TypeName, vars),
				Config:       cfg,
				ExplicitDeps: deps,
				LockedAttrs:  append([]string(nil), rt.LockedAttrs...),
				Annotations:  anns,
			})
		}
	}

	var outputs map[string]any
	if len(sp.Outputs) > 0 {
		baseVars := paramsToStringMap(resolvedParams)
		outputs = substMap(sp.Outputs, baseVars)
	}
	return out, outputs, nil
}

// resolveBlueprintRefs resolves cross-blueprint composition references of the form:
// `{"$blueprint": "<blueprint_id>/<instance>", "output": "<output_name>"}`
// directly into the target BlueprintInstance's typed output (typically a `{"$ref": ..., "attr": ...}`!).
func resolveBlueprintRefs(ctx context.Context, eng *tx.Engine, cfg map[string]any) (map[string]any, error) {
	if cfg == nil {
		return nil, nil
	}
	var walk func(v any) (any, error)
	walk = func(v any) (any, error) {
		switch tv := v.(type) {
		case map[string]any:
			if bpRef, ok := tv["$blueprint"].(string); ok && bpRef != "" {
				outName, _ := tv["output"].(string)
				parts := strings.SplitN(bpRef, "/", 2)
				if len(parts) != 2 || parts[0] == "" || parts[1] == "" || outName == "" {
					return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("invalid $blueprint reference %q (expected '<blueprint_id>/<instance>' with 'output')", bpRef), false, "use {\"$blueprint\":\"private-vpc/payments\",\"output\":\"vpc_id\"}", nil)
				}
				inst, err := eng.Store.GetBlueprintInstance(ctx, parts[0], parts[1])
				if err != nil {
					return nil, err
				}
				if inst == nil {
					return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("referenced blueprint instance %q not found", bpRef), false, "instantiate the upstream blueprint first", nil)
				}
				val, exists := inst.Outputs[outName]
				if !exists {
					return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("blueprint instance %q has no output %q", bpRef, outName), false, "inspect upstream blueprint outputs via blueprint.describe", nil)
				}
				return val, nil
			}
			m := make(map[string]any, len(tv))
			for k, val := range tv {
				rv, err := walk(val)
				if err != nil {
					return nil, err
				}
				m[k] = rv
			}
			return m, nil
		case []any:
			arr := make([]any, len(tv))
			for i, item := range tv {
				rv, err := walk(item)
				if err != nil {
					return nil, err
				}
				arr[i] = rv
			}
			return arr, nil
		default:
			return v, nil
		}
	}
	res, err := walk(cfg)
	if err != nil {
		return nil, err
	}
	return res.(map[string]any), nil
}

// mergeBlueprintOverrides performs a 3-way merge between:
// - oldBase: what the prior blueprint version emitted
// - current: the live node's current DesiredConfig (including any agent/human tx.patch overrides)
// - newBase: what the new blueprint version/reconfiguration emits
// Rules:
//   - Attributes in lockedAttrs are ALWAYS taken from newBase (platform invariant).
//   - For non-locked map attributes (like `tags`): keys added/customized by users (`cur[k] != old[k]`)
//     are preserved UNLESS the new blueprint explicitly changed that same key (`new[k] != old[k]`),
//     in which case newBase wins cleanly!
//   - For non-locked top-level attributes: if the user customized the attribute (`cur != old`) and
//     newBase did NOT change it from oldBase (`new == old`), preserve the user's customization!
func mergeBlueprintOverrides(oldBase, current, newBase map[string]any, lockedAttrs []string) (map[string]any, []string) {
	merged := provider.DeepCloneMap(newBase)
	if merged == nil {
		merged = map[string]any{}
	}
	if oldBase == nil || current == nil {
		return merged, nil
	}
	lockedSet := make(map[string]bool, len(lockedAttrs))
	for _, a := range lockedAttrs {
		lockedSet[a] = true
	}

	var preserved []string
	curKeys := make([]string, 0, len(current))
	for k := range current {
		curKeys = append(curKeys, k)
	}
	sort.Strings(curKeys)

	for _, k := range curKeys {
		if lockedSet[k] {
			continue
		}
		curVal := current[k]
		oldVal, hadOld := oldBase[k]
		newVal, hasNew := merged[k]

		// Deep 3-way merge for top-level maps (e.g. tags)!
		curMap, curIsMap := curVal.(map[string]any)
		newMap, newIsMap := newVal.(map[string]any)
		if curIsMap && newIsMap {
			oldMap, _ := oldVal.(map[string]any)
			combined := provider.DeepCloneMap(newMap)
			mapPreserved := false
			for mk, mv := range curMap {
				oldMV, hadOldMK := oldMap[mk]
				newMV, hasNewMK := newMap[mk]
				userModified := !hadOldMK || !bpJSONEqual(mv, oldMV)
				bpChanged := hasNewMK && (!hadOldMK || !bpJSONEqual(newMV, oldMV))
				if userModified && !bpChanged {
					combined[mk] = mv
					mapPreserved = true
				}
			}
			merged[k] = combined
			if mapPreserved {
				preserved = append(preserved, k)
			}
			continue
		}

		// Top-level scalar/list attribute: if user customized it and blueprint didn't change it from oldBase, preserve override!
		userModified := !hadOld || !bpJSONEqual(curVal, oldVal)
		bpChanged := hasNew && (!hadOld || !bpJSONEqual(newVal, oldVal))
		if userModified && !bpChanged {
			merged[k] = curVal
			preserved = append(preserved, k)
		}
	}
	sort.Strings(preserved)
	return merged, preserved
}

func evalWhen(expr string, params map[string]any) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true
	}
	if strings.Contains(expr, "==") {
		parts := strings.SplitN(expr, "==", 2)
		lhs := strings.TrimSpace(parts[0])
		rhs := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		v, ok := params[lhs]
		return ok && fmt.Sprint(v) == rhs
	}
	if strings.Contains(expr, "!=") {
		parts := strings.SplitN(expr, "!=", 2)
		lhs := strings.TrimSpace(parts[0])
		rhs := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		v, ok := params[lhs]
		return !ok || fmt.Sprint(v) != rhs
	}
	neg := false
	if strings.HasPrefix(expr, "!") {
		neg = true
		expr = strings.TrimSpace(strings.TrimPrefix(expr, "!"))
	}
	v, ok := params[expr]
	truthy := false
	if ok && v != nil {
		switch tv := v.(type) {
		case bool:
			truthy = tv
		case string:
			truthy = tv != "" && !strings.EqualFold(tv, "false") && tv != "0"
		case int:
			truthy = tv != 0
		case int64:
			truthy = tv != 0
		case float64:
			truthy = tv != 0
		case []any:
			truthy = len(tv) > 0
		case map[string]any:
			truthy = len(tv) > 0
		default:
			truthy = true
		}
	}
	if neg {
		return !truthy
	}
	return truthy
}

func validateAndBindParams(specs []ParamSpec, provided map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(specs))
	for _, ps := range specs {
		v, ok := provided[ps.Name]
		if !ok || v == nil {
			if ps.Default != nil {
				v = ps.Default
			} else if ps.Required {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("missing required blueprint parameter %q (%s)", ps.Name, ps.Type), false, fmt.Sprintf("provide params.%s", ps.Name), nil)
			} else {
				continue
			}
		}
		switch ps.Type {
		case "string":
			s, ok := v.(string)
			if !ok {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q expects string, got %T", ps.Name, v), false, "fix param type", nil)
			}
			if len(ps.Enum) > 0 && !strInSlice(s, ps.Enum) {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q=%q not in allowed enum %v", ps.Name, s, ps.Enum), false, fmt.Sprintf("choose one of %v", ps.Enum), nil)
			}
			if ps.Min != nil && len(s) < *ps.Min {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q length %d < min %d", ps.Name, len(s), *ps.Min), false, "adjust param length", nil)
			}
			if ps.Max != nil && len(s) > *ps.Max {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q length %d > max %d", ps.Name, len(s), *ps.Max), false, "adjust param length", nil)
			}
			if ps.Pattern != "" {
				re, err := regexp.Compile(ps.Pattern)
				if err == nil && !re.MatchString(s) {
					return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q=%q does not match pattern %q", ps.Name, s, ps.Pattern), false, "match required pattern", nil)
				}
			}
			switch ps.Format {
			case "cidr":
				if _, _, err := net.ParseCIDR(s); err != nil {
					return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q=%q is not a valid CIDR block", ps.Name, s), false, "provide valid CIDR e.g. 10.50.0.0/16", nil)
				}
			case "cidr_prefix":
				if _, _, err := net.ParseCIDR(s + ".0.0/16"); err != nil {
					return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q=%q is not a valid two-octet CIDR prefix (e.g. 10.55)", ps.Name, s), false, "provide two IPv4 octets like 10.55", nil)
				}
			}
		case "int":
			iv, err := toInt(v)
			if err != nil {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q expects int, got %T", ps.Name, v), false, "fix param type", nil)
			}
			if ps.Min != nil && iv < *ps.Min {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q=%d < min %d", ps.Name, iv, *ps.Min), false, "provide value >= min", nil)
			}
			if ps.Max != nil && iv > *ps.Max {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q=%d > max %d", ps.Name, iv, *ps.Max), false, "provide value <= max", nil)
			}
			v = iv
		case "bool":
			if _, ok := v.(bool); !ok {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q expects bool, got %T", ps.Name, v), false, "fix param type", nil)
			}
		case "list":
			var length int
			switch lv := v.(type) {
			case []any:
				length = len(lv)
			case []string:
				arr := make([]any, len(lv))
				for i, s := range lv {
					arr[i] = s
				}
				v = arr
				length = len(lv)
			default:
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q expects list, got %T", ps.Name, v), false, "provide a JSON array", nil)
			}
			if ps.Min != nil && length < *ps.Min {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q list length %d < min %d", ps.Name, length, *ps.Min), false, "add items to list", nil)
			}
			if ps.Max != nil && length > *ps.Max {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q list length %d > max %d", ps.Name, length, *ps.Max), false, "reduce items in list", nil)
			}
		case "map":
			if _, ok := v.(map[string]any); !ok {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q expects map, got %T", ps.Name, v), false, "provide a JSON object", nil)
			}
		}
		out[ps.Name] = v
	}
	// Preserve any extra caller-provided params too.
	for k, v := range provided {
		if _, exists := out[k]; !exists {
			out[k] = v
		}
	}
	return out, nil
}

func paramsToStringMap(params map[string]any) map[string]string {
	out := make(map[string]string, len(params))
	for k, v := range params {
		out[k] = fmt.Sprint(v)
	}
	return out
}

func strInSlice(s string, slice []string) bool {
	for _, x := range slice {
		if x == s {
			return true
		}
	}
	return false
}

func isSimpleScalar(v any) bool {
	switch v.(type) {
	case string, bool, int, int64, float64:
		return true
	default:
		return false
	}
}

func bpJSONEqual(a, b any) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}

func toInt(v any) (int, error) {
	switch x := v.(type) {
	case int:
		return x, nil
	case int64:
		return int(x), nil
	case float64:
		return int(x), nil
	case json.Number:
		i, err := x.Int64()
		return int(i), err
	default:
		return 0, fmt.Errorf("not an int")
	}
}

func substString(s string, vars map[string]string) string {
	out := s
	for k, v := range vars {
		out = strings.ReplaceAll(out, "${"+k+"}", v)
	}
	return out
}

func substMap(m map[string]any, vars map[string]string) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[substString(k, vars)] = substAny(v, vars)
	}
	return out
}

func substAny(v any, vars map[string]string) any {
	switch tv := v.(type) {
	case string:
		return substString(tv, vars)
	case map[string]any:
		return substMap(tv, vars)
	case []any:
		arr := make([]any, len(tv))
		for i, item := range tv {
			arr[i] = substAny(item, vars)
		}
		return arr
	default:
		return v
	}
}
