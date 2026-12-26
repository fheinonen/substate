package graph

import (
	"sort"

	"github.com/fheinonen/substate/v2/internal/store"
)

// NodeView is a compact, sensitive-masked representation of a node for agent consumption.
type NodeView struct {
	NodeID          string                 `json:"node_id"`
	AccountID       string                 `json:"account_id,omitempty"`
	Region          string                 `json:"region,omitempty"`
	ProviderKey     string                 `json:"provider_key"`
	ProviderVersion string                 `json:"provider_version,omitempty"`
	TypeName        string                 `json:"type_name"`
	Status          store.NodeStatus       `json:"status"`
	FencingToken    int64                  `json:"fencing_token"`
	LastObservedAt  int64                  `json:"last_observed_at"`
	DesiredConfig   map[string]any         `json:"desired_config,omitempty"`
	LiveState       map[string]any         `json:"live_state,omitempty"`
	Annotations     []store.NodeAnnotation `json:"annotations,omitempty"`
	ActiveClaim     *store.SubgraphClaim   `json:"active_claim,omitempty"`
}

// NeighborResult returns a bounded depth-N neighborhood slice around a node.
type NeighborResult struct {
	Center       *NodeView              `json:"center"`
	Depth        int                    `json:"depth"`
	Upstream     []*NodeView            `json:"upstream,omitempty"`
	Downstream   []*NodeView            `json:"downstream,omitempty"`
	Edges        []store.Edge           `json:"edges,omitempty"`
	Annotations  []store.NodeAnnotation `json:"annotations,omitempty"`
	ActiveClaims []store.SubgraphClaim  `json:"active_claims,omitempty"`
}

// ImpactResult summarizes the exact downstream blast radius of changing target nodes.
type ImpactResult struct {
	Targets           []string               `json:"targets"`
	DownstreamNodes   []string               `json:"downstream_nodes,omitempty"`
	TotalAffected     int                    `json:"total_affected"`
	AffectedTypes     map[string]int         `json:"affected_types,omitempty"`
	AffectedAccounts  []string               `json:"affected_accounts,omitempty"`
	AffectedRegions   []string               `json:"affected_regions,omitempty"`
	PinnedConstraints []store.NodeAnnotation `json:"pinned_constraints,omitempty"`
	ActiveClaims      []store.SubgraphClaim  `json:"active_claims,omitempty"`
}

// ComputeNeighborhood returns bounded depth-N upstream and downstream node IDs and connecting edges.
func ComputeNeighborhood(centerID string, depth int, edges []store.Edge) (upstream []string, downstream []string, subEdges []store.Edge) {
	if depth <= 0 {
		depth = 1
	}
	upAdj := make(map[string][]string)
	downAdj := make(map[string][]string)
	for _, e := range edges {
		upAdj[e.FromNodeID] = append(upAdj[e.FromNodeID], e.ToNodeID)
		downAdj[e.ToNodeID] = append(downAdj[e.ToNodeID], e.FromNodeID)
	}
	upSet := boundedBFS(centerID, depth, upAdj)
	downSet := boundedBFS(centerID, depth, downAdj)

	included := map[string]bool{centerID: true}
	for id := range upSet {
		upstream = append(upstream, id)
		included[id] = true
	}
	for id := range downSet {
		downstream = append(downstream, id)
		included[id] = true
	}
	sort.Strings(upstream)
	sort.Strings(downstream)

	for _, e := range edges {
		if included[e.FromNodeID] && included[e.ToNodeID] {
			subEdges = append(subEdges, e)
		}
	}
	return upstream, downstream, subEdges
}

func boundedBFS(start string, maxDepth int, adj map[string][]string) map[string]bool {
	type item struct {
		id    string
		depth int
	}
	visited := map[string]bool{start: true}
	out := make(map[string]bool)
	q := []item{{id: start, depth: 0}}
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		if cur.depth >= maxDepth {
			continue
		}
		for _, nxt := range adj[cur.id] {
			if visited[nxt] {
				continue
			}
			visited[nxt] = true
			out[nxt] = true
			q = append(q, item{id: nxt, depth: cur.depth + 1})
		}
	}
	return out
}

// ComputeImpact summarizes the blast radius for targetIDs given all nodes, edges, annotations, and active claims.
func ComputeImpact(targetIDs []string, nodes map[string]*store.Node, edges []store.Edge, annotations []store.NodeAnnotation, claims []store.SubgraphClaim) ImpactResult {
	targets := make([]string, 0, len(targetIDs))
	tSeen := make(map[string]bool)
	for _, id := range targetIDs {
		if id != "" && !tSeen[id] {
			tSeen[id] = true
			targets = append(targets, id)
		}
	}
	sort.Strings(targets)

	downstream := TransitiveDownstream(targets, edges)
	affectedSet := make(map[string]bool, len(targets)+len(downstream))
	for _, id := range targets {
		affectedSet[id] = true
	}
	for _, id := range downstream {
		affectedSet[id] = true
	}

	typesCount := make(map[string]int)
	acctSet := make(map[string]bool)
	regSet := make(map[string]bool)
	for id := range affectedSet {
		if n, ok := nodes[id]; ok && n != nil {
			if n.TypeName != "" {
				typesCount[n.TypeName]++
			}
			if n.AccountID != "" {
				acctSet[n.AccountID] = true
			}
			if n.Region != "" {
				regSet[n.Region] = true
			}
		}
	}
	var accts, regs []string
	for a := range acctSet {
		accts = append(accts, a)
	}
	for r := range regSet {
		regs = append(regs, r)
	}
	sort.Strings(accts)
	sort.Strings(regs)

	var pinned []store.NodeAnnotation
	for _, a := range annotations {
		if a.Pinned && affectedSet[a.NodeID] {
			pinned = append(pinned, a)
		}
	}
	var activeClaims []store.SubgraphClaim
	for _, c := range claims {
		if affectedSet[c.NodeID] {
			activeClaims = append(activeClaims, c)
		}
	}

	return ImpactResult{
		Targets:           targets,
		DownstreamNodes:   downstream,
		TotalAffected:     len(affectedSet),
		AffectedTypes:     typesCount,
		AffectedAccounts:  accts,
		AffectedRegions:   regs,
		PinnedConstraints: pinned,
		ActiveClaims:      activeClaims,
	}
}
