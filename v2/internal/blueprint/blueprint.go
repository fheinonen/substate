package blueprint

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/fheinonen/substate/v2/internal/oracle"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

// ParamSpec defines a single strictly typed input parameter for a Graph Blueprint.
type ParamSpec struct {
	Name        string `json:"name"`
	Type        string `json:"type"` // "string" | "int" | "bool"
	Required    bool   `json:"required,omitempty"`
	Default     any    `json:"default,omitempty"`
	Description string `json:"description,omitempty"`
}

// AnnotationTemplate defines institutional memory or safety constraints stamped onto instantiated nodes.
type AnnotationTemplate struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Pinned bool   `json:"pinned,omitempty"`
}

// ResourceTemplate defines a parameterized resource (with optional CountParam expansion) inside a Blueprint.
type ResourceTemplate struct {
	NodeIDTemplate string               `json:"node_id_template"`
	ProviderKey    string               `json:"provider_key"`
	TypeName       string               `json:"type_name"`
	AccountID      string               `json:"account_id,omitempty"`
	Region         string               `json:"region,omitempty"`
	CountParam     string               `json:"count_param,omitempty"` // optional int param expanding 0..N-1 with ${index} & ${az_letter}
	ConfigTemplate map[string]any       `json:"config_template"`
	ExplicitDeps   []string             `json:"explicit_deps,omitempty"`
	Annotations    []AnnotationTemplate `json:"annotations,omitempty"`
}

// Spec is the full versioned definition of a Typed Infrastructure Graph Blueprint.
// Replaces opaque Terraform `module {}` trees with typed, schema-validated golden paths.
type Spec struct {
	BlueprintID string                 `json:"blueprint_id"`
	Version     string                 `json:"version"`
	Description string                 `json:"description,omitempty"`
	Params      []ParamSpec            `json:"params,omitempty"`
	Resources   []ResourceTemplate     `json:"resources"`
	Invariants  []oracle.InvariantSpec `json:"invariants,omitempty"`
	Probes      []oracle.ProbeSpec     `json:"probes,omitempty"`
}

// BuiltinBlueprints returns golden-path blueprints available out of the box (and overridable in DB).
func BuiltinBlueprints() []Spec {
	return []Spec{
		{
			BlueprintID: "private-vpc",
			Version:     "v1",
			Description: "Golden-path VPC with multi-AZ subnets, DNS hostnames, and pinned owner provenance",
			Params: []ParamSpec{
				{Name: "name", Type: "string", Required: true, Description: "Logical instance name"},
				{Name: "cidr_prefix", Type: "string", Default: "10.70", Description: "First two IPv4 octets (e.g. 10.70 -> 10.70.0.0/16)"},
				{Name: "subnet_count", Type: "int", Default: 2, Description: "Number of AZ subnets to create (1..3)"},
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
		},
		{
			BlueprintID: "private-vpc",
			Version:     "v2",
			Description: "Upgraded golden-path VPC v2 enforcing FlowLogsPolicy=required and ManagedBy governance tags",
			Params: []ParamSpec{
				{Name: "name", Type: "string", Required: true, Description: "Logical instance name"},
				{Name: "cidr_prefix", Type: "string", Default: "10.70", Description: "First two IPv4 octets"},
				{Name: "subnet_count", Type: "int", Default: 2, Description: "Number of AZ subnets (1..3)"},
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
		},
		{
			BlueprintID: "secure-ssm-service",
			Version:     "v1",
			Description: "Encrypted KMS key (pinned do_not_delete) + SecureString SSM parameter with convergence probe",
			Params: []ParamSpec{
				{Name: "name", Type: "string", Required: true, Description: "Service name"},
				{Name: "param_path", Type: "string", Required: true, Description: "SSM parameter path (e.g. /svc/api-key)"},
				{Name: "secret_value", Type: "string", Required: true, Description: "Secret value stored as SecureString"},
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
					ExplicitDeps: []string{"aws_kms_key.${name}"},
				},
			},
			Probes: []oracle.ProbeSpec{
				{Name: "ssm-exists", Kind: "read_exists", NodeID: "aws_ssm_parameter.${name}"},
			},
		},
	}
}

// Register saves a custom versioned Blueprint into the GraphStore.
func Register(ctx context.Context, eng *tx.Engine, spec Spec, updatedBy string) (*store.BlueprintRecord, error) {
	if spec.BlueprintID == "" || spec.Version == "" || len(spec.Resources) == 0 {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "blueprint_id, version, and at least one resource template are required", false, "provide valid blueprint spec", nil)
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
	return rec, nil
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

type InstantiateReq struct {
	TxID        string         `json:"tx_id,omitempty"`
	AgentID     string         `json:"agent_id,omitempty"`
	BlueprintID string         `json:"blueprint_id"`
	Version     string         `json:"version"`
	Instance    string         `json:"instance,omitempty"` // defaults to params["name"]
	Params      map[string]any `json:"params"`
}

type InstantiateResult struct {
	TxID         string                 `json:"tx_id"`
	BlueprintID  string                 `json:"blueprint_id"`
	Version      string                 `json:"version"`
	Instance     string                 `json:"instance"`
	NodesPatched []string               `json:"nodes_patched"`
	Invariants   []oracle.InvariantSpec `json:"invariants,omitempty"`
	Probes       []oracle.ProbeSpec     `json:"probes,omitempty"`
}

// Instantiate validates typed params and expands a Blueprint directly into schema-validated CoW patches.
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

	paramsJSON, _ := json.Marshal(resolvedParams)
	var patched []string

	for _, rt := range sp.Resources {
		count := 1
		if rt.CountParam != "" {
			c, err := toInt(resolvedParams[rt.CountParam])
			if err != nil || c < 0 || c > 64 {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("invalid count_param %q=%v", rt.CountParam, resolvedParams[rt.CountParam]), false, "provide an integer between 0 and 64", nil)
			}
			count = c
		}
		for idx := 0; idx < count; idx++ {
			vars := make(map[string]string, len(resolvedParams)+4)
			for k, v := range resolvedParams {
				vars[k] = fmt.Sprint(v)
			}
			vars["index"] = strconv.Itoa(idx)
			vars["index_plus_1"] = strconv.Itoa(idx + 1)
			vars["az_letter"] = string(rune('a' + (idx % 6)))

			nodeID := substString(rt.NodeIDTemplate, vars)
			cfg := substMap(rt.ConfigTemplate, vars)
			deps := make([]string, len(rt.ExplicitDeps))
			for i, d := range rt.ExplicitDeps {
				deps[i] = substString(d, vars)
			}

			if _, err := eng.Patch(ctx, tx.PatchReq{
				TxID:         txID,
				Op:           store.PatchUpsert,
				NodeID:       nodeID,
				AccountID:    substString(rt.AccountID, vars),
				Region:       substString(rt.Region, vars),
				ProviderKey:  substString(rt.ProviderKey, vars),
				TypeName:     substString(rt.TypeName, vars),
				Config:       cfg,
				ExplicitDeps: deps,
			}); err != nil {
				return nil, err
			}
			patched = append(patched, nodeID)

			// Stamp blueprint provenance & pinned annotations onto the node.
			author := req.AgentID
			if author == "" {
				author = "blueprint:" + sp.BlueprintID
			}
			_, _ = eng.AnnotateNode(ctx, tx.AnnotateReq{
				NodeID: nodeID, Key: "blueprint", Value: sp.BlueprintID + "@" + sp.Version, Pinned: false, Author: author,
			})
			_, _ = eng.AnnotateNode(ctx, tx.AnnotateReq{
				NodeID: nodeID, Key: "blueprint_instance", Value: instance, Pinned: false, Author: author,
			})
			_, _ = eng.AnnotateNode(ctx, tx.AnnotateReq{
				NodeID: nodeID, Key: "blueprint_params", Value: string(paramsJSON), Pinned: false, Author: author,
			})
			for _, ann := range rt.Annotations {
				_, _ = eng.AnnotateNode(ctx, tx.AnnotateReq{
					NodeID: nodeID, Key: ann.Key, Value: substString(ann.Value, vars), Pinned: ann.Pinned, Author: author,
				})
			}
		}
	}

	// Render template vars on invariants & probes too.
	baseVars := make(map[string]string, len(resolvedParams))
	for k, v := range resolvedParams {
		baseVars[k] = fmt.Sprint(v)
	}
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

	return &InstantiateResult{
		TxID:         txID,
		BlueprintID:  sp.BlueprintID,
		Version:      sp.Version,
		Instance:     instance,
		NodesPatched: patched,
		Invariants:   invs,
		Probes:       probes,
	}, nil
}

type UpgradeReq struct {
	TxID        string `json:"tx_id,omitempty"`
	AgentID     string `json:"agent_id,omitempty"`
	BlueprintID string `json:"blueprint_id"`
	FromVersion string `json:"from_version"`
	ToVersion   string `json:"to_version"`
}

type UpgradeResult struct {
	TxID              string   `json:"tx_id"`
	BlueprintID       string   `json:"blueprint_id"`
	FromVersion       string   `json:"from_version"`
	ToVersion         string   `json:"to_version"`
	InstancesUpgraded []string `json:"instances_upgraded"`
	NodesPatched      []string `json:"nodes_patched"`
}

// Upgrade finds every deployed instance stamped with blueprint=<id>@<from_version>,
// re-instantiates each instance using <to_version> inside a single CoW branch ready for canary rollout.
func Upgrade(ctx context.Context, eng *tx.Engine, req UpgradeReq) (*UpgradeResult, error) {
	if req.BlueprintID == "" || req.FromVersion == "" || req.ToVersion == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "blueprint_id, from_version, and to_version are required", false, "provide blueprint upgrade coordinates", nil)
	}
	if _, err := resolveSpec(ctx, eng, req.BlueprintID, req.ToVersion); err != nil {
		return nil, err
	}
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
	instances := make(map[string]map[string]any)
	for _, kv := range byNode {
		if kv["blueprint"] != targetTag {
			continue
		}
		inst := kv["blueprint_instance"]
		if inst == "" {
			inst = "default"
		}
		if _, seen := instances[inst]; seen {
			continue
		}
		var params map[string]any
		_ = json.Unmarshal([]byte(kv["blueprint_params"]), &params)
		instances[inst] = params
	}
	if len(instances) == 0 {
		return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("no tracked instances found for %s", targetTag), false, "verify deployed blueprint versions via graph.query", nil)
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
		TxID:              txID,
		BlueprintID:       req.BlueprintID,
		FromVersion:       req.FromVersion,
		ToVersion:         req.ToVersion,
		InstancesUpgraded: instNames,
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
	}
	return res, nil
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
			if _, ok := v.(string); !ok {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q expects string, got %T", ps.Name, v), false, "fix param type", nil)
			}
		case "int":
			iv, err := toInt(v)
			if err != nil {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q expects int, got %T", ps.Name, v), false, "fix param type", nil)
			}
			v = iv
		case "bool":
			if _, ok := v.(bool); !ok {
				return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("blueprint param %q expects bool, got %T", ps.Name, v), false, "fix param type", nil)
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
