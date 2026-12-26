package projection

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

// ImportTFJSONReq imports evaluated JSON output from `terraform show -json` or `tofu show -json`
// (either a saved plan's `planned_values` or a state's `values`), flattening nested modules,
// `for_each`, and `count` instances directly into schema-validated CoW branch patches.
type ImportTFJSONReq struct {
	TxID         string `json:"tx_id,omitempty"`
	AgentID      string `json:"agent_id,omitempty"`
	Path         string `json:"path,omitempty"`
	JSONContent  string `json:"json_content,omitempty"`
	AccountID    string `json:"account_id,omitempty"`
	Region       string `json:"region,omitempty"`
	ProviderKey  string `json:"provider_key,omitempty"` // optional override; otherwise inferred from type prefix
	PruneMissing bool   `json:"prune_missing,omitempty"`
}

type tfShowDoc struct {
	PlannedValues *tfShowValues `json:"planned_values"`
	Values        *tfShowValues `json:"values"`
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

// ImportEvaluatedTFJSON projects `terraform show -json` / `tofu show -json` output into a CoW branch,
// giving 100% legacy module/`for_each`/`count`/stdlib parity without an embedded HCL2 interpreter.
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

	txID := req.TxID
	if txID == "" {
		agent := req.AgentID
		if agent == "" {
			agent = "tfjson-importer"
		}
		beg, err := eng.Begin(ctx, tx.BeginReq{
			AgentID:     agent,
			Description: fmt.Sprintf("evaluated Terraform/OpenTofu JSON import (%d resource(s))", len(resources)),
		})
		if err != nil {
			return nil, err
		}
		txID = beg.Branch.TxID
	}

	res := &ImportResult{TxID: txID, ParsedCount: len(resources)}
	seen := make(map[string]bool, len(resources))

	for _, r := range resources {
		nodeID := r.Address
		if nodeID == "" {
			nodeID = r.Type + "." + r.Name
		}
		seen[nodeID] = true

		pKey := req.ProviderKey
		if pKey == "" {
			pKey = inferProviderKey(r.Type)
		}

		// Filter out null & read-only computed attributes using live provider schema so the patch validates cleanly!
		cfg := make(map[string]any)
		sc, _ := eng.DescribeSchema(ctx, pKey, r.Type)
		for k, v := range r.Values {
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

		if _, err := eng.Patch(ctx, tx.PatchReq{
			TxID:         txID,
			Op:           store.PatchUpsert,
			NodeID:       nodeID,
			AccountID:    req.AccountID,
			Region:       req.Region,
			ProviderKey:  pKey,
			TypeName:     r.Type,
			Config:       cfg,
			ExplicitDeps: r.DependsOn,
		}); err != nil {
			return nil, err
		}
		res.PatchesApplied++
		res.Upserted = append(res.Upserted, nodeID)
	}

	if req.PruneMissing {
		existing, err := eng.Store.ListNodes(ctx, store.NodeFilter{})
		if err != nil {
			return nil, err
		}
		var toDel []string
		for _, n := range existing {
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

// Keep strings referenced for helper consistency.
var _ = strings.TrimSpace
