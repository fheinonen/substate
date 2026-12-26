package risk

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fheinonen/substate/v2/internal/store"
)

// Tier classifies the reversibility and operational blast radius of an infrastructure mutation.
type Tier string

const (
	TierReversible   Tier = "REVERSIBLE"
	TierDisruptive   Tier = "DISRUPTIVE"
	TierIrreversible Tier = "IRREVERSIBLE"
)

func TierRank(t Tier) int {
	switch t {
	case TierReversible:
		return 0
	case TierDisruptive:
		return 1
	case TierIrreversible:
		return 2
	default:
		return 0
	}
}

func MaxTier(a, b Tier) Tier {
	if TierRank(b) > TierRank(a) {
		return b
	}
	return a
}

// statefulResourceTypes hold persistent data, encryption keys, or state that cannot be recreated losslessly.
var statefulResourceTypes = map[string]bool{
	"aws_db_instance":           true,
	"aws_rds_cluster":           true,
	"aws_s3_bucket":             true,
	"aws_kms_key":               true,
	"aws_dynamodb_table":        true,
	"aws_secretsmanager_secret": true,
	"aws_ebs_volume":            true,
	"aws_efs_file_system":       true,
	"aws_sqs_queue":             true,
	"aws_sns_topic":             true,
}

// disruptiveUpdateAttrs mark attributes whose in-place modification can sever live traffic or weaken security.
var disruptiveUpdateAttrs = map[string]bool{
	"cidr_block":          true,
	"ingress":             true,
	"egress":              true,
	"assume_role_policy":  true,
	"publicly_accessible": true,
	"policy":              true,
}

// ActionRisk is the per-node risk classification produced during tx.simulate and enforced on tx.commit.
type ActionRisk struct {
	NodeID            string   `json:"node_id"`
	TypeName          string   `json:"type_name"`
	Action            string   `json:"action"` // NOOP | CREATE | UPDATE | DELETE | REPLACE
	Tier              Tier     `json:"tier"`
	Reasons           []string `json:"reasons,omitempty"`
	RequiresReplace   []string `json:"requires_replace,omitempty"`
	ChangedAttrs      []string `json:"changed_attrs,omitempty"`
	PinnedConstraints []string `json:"pinned_constraints,omitempty"`
}

// ClassifyAction determines the ReversibilityTier of a planned node action.
func ClassifyAction(nodeID, typeName, action string, requiresReplace, changedAttrs []string, annotations []store.NodeAnnotation) ActionRisk {
	ar := ActionRisk{
		NodeID:          nodeID,
		TypeName:        typeName,
		Action:          action,
		Tier:            TierReversible,
		RequiresReplace: requiresReplace,
		ChangedAttrs:    changedAttrs,
	}
	if action == "NOOP" || action == "" {
		return ar
	}

	hasDoNotDelete := false
	for _, ann := range annotations {
		if !ann.Pinned {
			continue
		}
		label := fmt.Sprintf("%s=%s", ann.Key, ann.Value)
		ar.PinnedConstraints = append(ar.PinnedConstraints, label)
		low := strings.ToLower(ann.Key + "=" + ann.Value)
		if strings.Contains(low, "do_not_delete") || strings.Contains(low, "stateful") || strings.Contains(low, "no_destroy") {
			hasDoNotDelete = true
		}
	}
	sort.Strings(ar.PinnedConstraints)

	switch action {
	case "CREATE":
		ar.Tier = TierReversible
		ar.Reasons = append(ar.Reasons, "new resource creation can be rolled back cleanly")
	case "DELETE", "REPLACE":
		if statefulResourceTypes[typeName] {
			ar.Tier = TierIrreversible
			ar.Reasons = append(ar.Reasons, fmt.Sprintf("%s on stateful resource type %s risks permanent data/key loss", action, typeName))
		} else if hasDoNotDelete {
			ar.Tier = TierIrreversible
			ar.Reasons = append(ar.Reasons, fmt.Sprintf("%s targets node with pinned do_not_delete/stateful constraint", action))
		} else {
			ar.Tier = TierDisruptive
			if action == "REPLACE" {
				ar.Reasons = append(ar.Reasons, fmt.Sprintf("force-new replacement triggered by %v", requiresReplace))
			} else {
				ar.Reasons = append(ar.Reasons, "resource deletion may interrupt dependents")
			}
		}
	case "UPDATE":
		for _, attr := range changedAttrs {
			if disruptiveUpdateAttrs[attr] {
				ar.Tier = MaxTier(ar.Tier, TierDisruptive)
				ar.Reasons = append(ar.Reasons, fmt.Sprintf("in-place update modifies traffic/security-sensitive attribute %q", attr))
			}
		}
		if len(ar.Reasons) == 0 {
			ar.Reasons = append(ar.Reasons, "in-place update is reversible")
		}
	}
	return ar
}

// PolicyDecision is the non-overridable capability evaluation outcome for a simulation/commit.
type PolicyDecision struct {
	Allowed          bool     `json:"allowed"`
	ApprovalRequired bool     `json:"approval_required"`
	MaxTier          Tier     `json:"max_tier"`
	MutationCount    int      `json:"mutation_count"`
	DeniedReasons    []string `json:"denied_reasons,omitempty"`
	ApprovalReasons  []string `json:"approval_reasons,omitempty"`
	MatchedPolicies  []string `json:"matched_policies,omitempty"`
}

// EvaluatePolicies enforces all enabled DB AgentPolicies matching agentID (never overridable by callers).
func EvaluatePolicies(agentID string, actions []ActionRisk, policies []store.AgentPolicy) PolicyDecision {
	dec := PolicyDecision{
		Allowed: true,
		MaxTier: TierReversible,
	}

	var mutating []ActionRisk
	for _, a := range actions {
		if a.Action == "" || a.Action == "NOOP" {
			continue
		}
		mutating = append(mutating, a)
		dec.MaxTier = MaxTier(dec.MaxTier, a.Tier)
		// Even without an explicit policy, a pinned do_not_delete constraint always requires approval on DELETE/REPLACE.
		if (a.Action == "DELETE" || a.Action == "REPLACE") && len(a.PinnedConstraints) > 0 {
			for _, pc := range a.PinnedConstraints {
				low := strings.ToLower(pc)
				if strings.Contains(low, "do_not_delete") || strings.Contains(low, "no_destroy") {
					dec.ApprovalRequired = true
					dec.ApprovalReasons = append(dec.ApprovalReasons, fmt.Sprintf("node %s has pinned constraint %q blocking unapproved %s", a.NodeID, pc, a.Action))
				}
			}
		}
	}
	dec.MutationCount = len(mutating)
	if dec.MutationCount == 0 {
		return dec
	}

	for _, pol := range policies {
		if !pol.Enabled {
			continue
		}
		if !matchAgentPattern(pol.AgentPattern, agentID) {
			continue
		}
		dec.MatchedPolicies = append(dec.MatchedPolicies, pol.PolicyID)

		if pol.MaxMutations > 0 && dec.MutationCount > pol.MaxMutations {
			dec.Allowed = false
			dec.DeniedReasons = append(dec.DeniedReasons, fmt.Sprintf("policy %s: %d mutations exceed max_mutations=%d", pol.PolicyID, dec.MutationCount, pol.MaxMutations))
		}

		for _, a := range mutating {
			// AllowedNodePrefixes check
			if len(pol.AllowedNodePrefixes) > 0 && !hasAnyPrefix(a.NodeID, pol.AllowedNodePrefixes) {
				dec.Allowed = false
				dec.DeniedReasons = append(dec.DeniedReasons, fmt.Sprintf("policy %s: node %s is outside allowed_node_prefixes %v", pol.PolicyID, a.NodeID, pol.AllowedNodePrefixes))
			}
			// DeniedNodePrefixes check
			if hasAnyPrefix(a.NodeID, pol.DeniedNodePrefixes) {
				dec.Allowed = false
				dec.DeniedReasons = append(dec.DeniedReasons, fmt.Sprintf("policy %s: node %s matches denied_node_prefixes", pol.PolicyID, a.NodeID))
			}
			// ProtectedTypes check (DELETE/REPLACE on protected types requires approval)
			if containsStr(pol.ProtectedTypes, a.TypeName) && (a.Action == "DELETE" || a.Action == "REPLACE") {
				dec.ApprovalRequired = true
				dec.ApprovalReasons = append(dec.ApprovalReasons, fmt.Sprintf("policy %s: %s on protected type %s (%s) requires approval", pol.PolicyID, a.Action, a.TypeName, a.NodeID))
			}
			// DenyTiers check
			if containsTier(pol.DenyTiers, a.Tier) {
				dec.Allowed = false
				dec.DeniedReasons = append(dec.DeniedReasons, fmt.Sprintf("policy %s: tier %s is denied for agent %s (node %s)", pol.PolicyID, a.Tier, agentID, a.NodeID))
			}
			// RequireApprovalTiers check
			if containsTier(pol.RequireApprovalTiers, a.Tier) {
				dec.ApprovalRequired = true
				dec.ApprovalReasons = append(dec.ApprovalReasons, fmt.Sprintf("policy %s: tier %s on node %s requires human approval", pol.PolicyID, a.Tier, a.NodeID))
			}
			// MaxReversibilityAuto check
			if pol.MaxReversibilityAuto != "" && TierRank(a.Tier) > TierRank(Tier(strings.ToUpper(pol.MaxReversibilityAuto))) {
				dec.ApprovalRequired = true
				dec.ApprovalReasons = append(dec.ApprovalReasons, fmt.Sprintf("policy %s: node %s tier %s exceeds max_reversibility_auto=%s", pol.PolicyID, a.NodeID, a.Tier, pol.MaxReversibilityAuto))
			}
		}
	}

	dec.DeniedReasons = dedupStrings(dec.DeniedReasons)
	dec.ApprovalReasons = dedupStrings(dec.ApprovalReasons)
	dec.MatchedPolicies = dedupStrings(dec.MatchedPolicies)
	return dec
}

func matchAgentPattern(pattern, agentID string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	if ok, err := filepath.Match(pattern, agentID); err == nil && ok {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(agentID, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == agentID
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func containsTier(slice []string, target Tier) bool {
	for _, s := range slice {
		if strings.EqualFold(s, string(target)) {
			return true
		}
	}
	return false
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
