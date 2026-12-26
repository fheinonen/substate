package oracle

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/fheinonen/substate/v2/internal/provider"
)

// InvariantSpec defines a pre-commit structural/security assertion evaluated over planned states.
type InvariantSpec struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"` // builtin:no_public_buckets | builtin:no_public_rds | builtin:no_unrestricted_ingress | attr_equals | attr_not_equals | attr_present
	NodeID   string `json:"node_id,omitempty"`
	TypeName string `json:"type_name,omitempty"`
	Attr     string `json:"attr,omitempty"`
	Expected any    `json:"expected,omitempty"`
}

// ProbeSpec defines a post-apply live convergence oracle checked after provider apply.
type ProbeSpec struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"` // read_attr_equals | read_exists | read_deleted
	NodeID     string `json:"node_id"`
	Attr       string `json:"attr,omitempty"`
	Expected   any    `json:"expected,omitempty"`
	Retries    int    `json:"retries,omitempty"`
	IntervalMs int    `json:"interval_ms,omitempty"`
}

// CheckResult is the outcome of a single pre-commit invariant or post-apply probe.
type CheckResult struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	NodeID  string `json:"node_id,omitempty"`
	Passed  bool   `json:"passed"`
	Message string `json:"message,omitempty"`
}

// Report aggregates all invariant or probe check results.
type Report struct {
	Passed  bool          `json:"passed"`
	Results []CheckResult `json:"results,omitempty"`
}

// PlannedNodeView provides minimal planned state context for pre-commit invariant checks.
type PlannedNodeView struct {
	NodeID       string
	ProviderKey  string
	TypeName     string
	Action       string
	PlannedState map[string]any
	Private      []byte
	Identity     map[string]any
}

// EvaluateInvariants checks pre-commit invariants against planned node states.
func EvaluateInvariants(specs []InvariantSpec, nodes map[string]PlannedNodeView) Report {
	rep := Report{Passed: true}
	for _, spec := range specs {
		switch spec.Kind {
		case "builtin:no_public_buckets":
			for _, n := range nodes {
				if n.Action == "DELETE" || n.TypeName != "aws_s3_bucket" {
					continue
				}
				if acl, _ := n.PlannedState["acl"].(string); strings.Contains(strings.ToLower(acl), "public") {
					rep.Passed = false
					rep.Results = append(rep.Results, CheckResult{
						Name:    spec.Name,
						Kind:    spec.Kind,
						NodeID:  n.NodeID,
						Passed:  false,
						Message: fmt.Sprintf("S3 bucket %s has public ACL %q", n.NodeID, acl),
					})
				} else {
					rep.Results = append(rep.Results, CheckResult{Name: spec.Name, Kind: spec.Kind, NodeID: n.NodeID, Passed: true})
				}
			}
		case "builtin:no_public_rds":
			for _, n := range nodes {
				if n.Action == "DELETE" || n.TypeName != "aws_db_instance" {
					continue
				}
				if pub, _ := n.PlannedState["publicly_accessible"].(bool); pub {
					rep.Passed = false
					rep.Results = append(rep.Results, CheckResult{
						Name:    spec.Name,
						Kind:    spec.Kind,
						NodeID:  n.NodeID,
						Passed:  false,
						Message: fmt.Sprintf("RDS instance %s sets publicly_accessible=true", n.NodeID),
					})
				} else {
					rep.Results = append(rep.Results, CheckResult{Name: spec.Name, Kind: spec.Kind, NodeID: n.NodeID, Passed: true})
				}
			}
		case "builtin:no_unrestricted_ingress":
			for _, n := range nodes {
				if n.Action == "DELETE" || n.TypeName != "aws_security_group" {
					continue
				}
				if hasUnrestrictedIngress(n.PlannedState["ingress"]) || hasUnrestrictedIngress(n.PlannedState["ingress_cidr"]) {
					rep.Passed = false
					rep.Results = append(rep.Results, CheckResult{
						Name:    spec.Name,
						Kind:    spec.Kind,
						NodeID:  n.NodeID,
						Passed:  false,
						Message: fmt.Sprintf("security group %s allows unrestricted 0.0.0.0/0 ingress", n.NodeID),
					})
				} else {
					rep.Results = append(rep.Results, CheckResult{Name: spec.Name, Kind: spec.Kind, NodeID: n.NodeID, Passed: true})
				}
			}
		case "attr_equals", "attr_not_equals", "attr_present":
			matchedAny := false
			for _, n := range nodes {
				if n.Action == "DELETE" {
					continue
				}
				if spec.NodeID != "" && n.NodeID != spec.NodeID {
					continue
				}
				if spec.TypeName != "" && n.TypeName != spec.TypeName {
					continue
				}
				matchedAny = true
				actual, exists := lookupAttr(n.PlannedState, spec.Attr)
				ok := false
				msg := ""
				switch spec.Kind {
				case "attr_present":
					ok = exists && actual != nil
					if !ok {
						msg = fmt.Sprintf("attribute %q missing on %s", spec.Attr, n.NodeID)
					}
				case "attr_equals":
					ok = exists && valuesEqual(actual, spec.Expected)
					if !ok {
						msg = fmt.Sprintf("attribute %q on %s is %v, expected %v", spec.Attr, n.NodeID, actual, spec.Expected)
					}
				case "attr_not_equals":
					ok = !exists || !valuesEqual(actual, spec.Expected)
					if !ok {
						msg = fmt.Sprintf("attribute %q on %s must not equal %v", spec.Attr, n.NodeID, spec.Expected)
					}
				}
				if !ok {
					rep.Passed = false
				}
				rep.Results = append(rep.Results, CheckResult{
					Name:    spec.Name,
					Kind:    spec.Kind,
					NodeID:  n.NodeID,
					Passed:  ok,
					Message: msg,
				})
			}
			if !matchedAny && spec.NodeID != "" {
				rep.Passed = false
				rep.Results = append(rep.Results, CheckResult{
					Name:    spec.Name,
					Kind:    spec.Kind,
					NodeID:  spec.NodeID,
					Passed:  false,
					Message: fmt.Sprintf("target node %s not found in planned graph", spec.NodeID),
				})
			}
		}
	}
	return rep
}

// RunPostApplyProbes executes live convergence probes via provider.Manager.Read after commit.
func RunPostApplyProbes(ctx context.Context, mgr provider.Manager, specs []ProbeSpec, applied map[string]PlannedNodeView) Report {
	rep := Report{Passed: true}
	for _, spec := range specs {
		attempts := spec.Retries + 1
		if attempts < 1 {
			attempts = 1
		}
		var lastResult CheckResult
		for attempt := 0; attempt < attempts; attempt++ {
			if attempt > 0 && spec.IntervalMs > 0 {
				select {
				case <-ctx.Done():
					lastResult = CheckResult{
						Name:    spec.Name,
						Kind:    spec.Kind,
						NodeID:  spec.NodeID,
						Passed:  false,
						Message: ctx.Err().Error(),
					}
					break
				case <-time.After(time.Duration(spec.IntervalMs) * time.Millisecond):
				}
			}
			lastResult = runSingleProbe(ctx, mgr, spec, applied)
			if lastResult.Passed {
				break
			}
		}
		if !lastResult.Passed {
			rep.Passed = false
		}
		rep.Results = append(rep.Results, lastResult)
	}
	return rep
}

func runSingleProbe(ctx context.Context, mgr provider.Manager, spec ProbeSpec, applied map[string]PlannedNodeView) CheckResult {
	view, ok := applied[spec.NodeID]
	if !ok {
		return CheckResult{
			Name:    spec.Name,
			Kind:    spec.Kind,
			NodeID:  spec.NodeID,
			Passed:  false,
			Message: fmt.Sprintf("node %s not present in applied state", spec.NodeID),
		}
	}
	resp, err := mgr.Read(ctx, provider.ReadRequest{
		ProviderKey:     view.ProviderKey,
		TypeName:        view.TypeName,
		CurrentState:    view.PlannedState,
		Private:         view.Private,
		CurrentIdentity: view.Identity,
	})
	if err != nil {
		return CheckResult{
			Name:    spec.Name,
			Kind:    spec.Kind,
			NodeID:  spec.NodeID,
			Passed:  false,
			Message: fmt.Sprintf("provider read error: %v", err),
		}
	}
	if hasErr, d := provider.HasErrorDiag(resp.Diagnostics); hasErr {
		return CheckResult{
			Name:    spec.Name,
			Kind:    spec.Kind,
			NodeID:  spec.NodeID,
			Passed:  false,
			Message: fmt.Sprintf("provider read diagnostic: %s", d.Summary),
		}
	}
	switch spec.Kind {
	case "read_exists":
		if resp.NewState == nil {
			return CheckResult{Name: spec.Name, Kind: spec.Kind, NodeID: spec.NodeID, Passed: false, Message: "resource does not exist in live provider"}
		}
		return CheckResult{Name: spec.Name, Kind: spec.Kind, NodeID: spec.NodeID, Passed: true}
	case "read_deleted":
		if resp.NewState != nil {
			return CheckResult{Name: spec.Name, Kind: spec.Kind, NodeID: spec.NodeID, Passed: false, Message: "resource still exists in live provider"}
		}
		return CheckResult{Name: spec.Name, Kind: spec.Kind, NodeID: spec.NodeID, Passed: true}
	case "read_attr_equals":
		if resp.NewState == nil {
			return CheckResult{Name: spec.Name, Kind: spec.Kind, NodeID: spec.NodeID, Passed: false, Message: "live state is nil (deleted)"}
		}
		actual, exists := lookupAttr(resp.NewState, spec.Attr)
		if !exists || !valuesEqual(actual, spec.Expected) {
			return CheckResult{
				Name:    spec.Name,
				Kind:    spec.Kind,
				NodeID:  spec.NodeID,
				Passed:  false,
				Message: fmt.Sprintf("live attribute %q=%v, expected %v", spec.Attr, actual, spec.Expected),
			}
		}
		return CheckResult{Name: spec.Name, Kind: spec.Kind, NodeID: spec.NodeID, Passed: true}
	default:
		return CheckResult{
			Name:    spec.Name,
			Kind:    spec.Kind,
			NodeID:  spec.NodeID,
			Passed:  false,
			Message: fmt.Sprintf("unknown probe kind %q", spec.Kind),
		}
	}
}

func lookupAttr(m map[string]any, path string) (any, bool) {
	if m == nil || path == "" {
		return nil, false
	}
	parts := strings.Split(path, ".")
	var cur any = m
	for _, p := range parts {
		cm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		v, exists := cm[p]
		if !exists {
			return nil, false
		}
		cur = v
	}
	return cur, true
}

func valuesEqual(a, b any) bool {
	if reflect.DeepEqual(a, b) {
		return true
	}
	// Handle JSON number comparisons (int vs float64).
	af, aok := toFloat(a)
	bf, bok := toFloat(b)
	if aok && bok {
		return af == bf
	}
	return fmt.Sprint(a) == fmt.Sprint(b)
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case float64:
		return x, true
	default:
		return 0, false
	}
}

func hasUnrestrictedIngress(v any) bool {
	switch tv := v.(type) {
	case []any:
		for _, item := range tv {
			if hasUnrestrictedIngress(item) {
				return true
			}
		}
	case map[string]any:
		if cidrs, ok := tv["cidr_blocks"].([]any); ok {
			for _, c := range cidrs {
				if s, _ := c.(string); s == "0.0.0.0/0" || s == "::/0" {
					return true
				}
			}
		}
	case string:
		return tv == "0.0.0.0/0" || tv == "::/0"
	}
	return false
}
