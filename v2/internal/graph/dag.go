package graph

import (
	"fmt"
	"sort"

	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/store"
)

// ExtractRefs walks a desired config map and extracts all {"$ref": "<node_id>", "attr": "..."} dependencies.
func ExtractRefs(fromNodeID string, cfg map[string]any, explicitDeps []string) []store.Edge {
	seen := make(map[string]store.Edge)
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch tv := v.(type) {
		case map[string]any:
			if refRaw, ok := tv["$ref"]; ok {
				if target, ok := refRaw.(string); ok && target != "" && target != fromNodeID {
					key := fromNodeID + "|" + target + "|" + path
					seen[key] = store.Edge{
						FromNodeID: fromNodeID,
						ToNodeID:   target,
						AttrPath:   path,
						Kind:       "ref",
					}
					return
				}
			}
			keys := make([]string, 0, len(tv))
			for k := range tv {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				nextPath := k
				if path != "" {
					nextPath = path + "." + k
				}
				walk(nextPath, tv[k])
			}
		case []any:
			for i, item := range tv {
				walk(fmt.Sprintf("%s[%d]", path, i), item)
			}
		}
	}
	walk("", cfg)
	for _, dep := range explicitDeps {
		if dep == "" || dep == fromNodeID {
			continue
		}
		key := fromNodeID + "|" + dep + "|explicit"
		if _, exists := seen[key]; !exists {
			seen[key] = store.Edge{
				FromNodeID: fromNodeID,
				ToNodeID:   dep,
				AttrPath:   "",
				Kind:       "explicit",
			}
		}
	}
	out := make([]store.Edge, 0, len(seen))
	for _, e := range seen {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ToNodeID != out[j].ToNodeID {
			return out[i].ToNodeID < out[j].ToNodeID
		}
		return out[i].AttrPath < out[j].AttrPath
	})
	return out
}

// ComputeWaves partitions nodeIDs into deterministic parallel DAG levels (parents before children).
// Edge{FromNodeID: child, ToNodeID: parent} means child depends on parent, so parent executes in an earlier wave.
func ComputeWaves(nodeIDs []string, edges []store.Edge) ([][]string, error) {
	inSet := make(map[string]bool, len(nodeIDs))
	unique := make([]string, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		if id == "" || inSet[id] {
			continue
		}
		inSet[id] = true
		unique = append(unique, id)
	}
	sort.Strings(unique)
	if len(unique) == 0 {
		return nil, nil
	}

	inDegree := make(map[string]int, len(unique))
	dependents := make(map[string][]string, len(unique))
	edgeSeen := make(map[string]bool)
	for _, id := range unique {
		inDegree[id] = 0
	}
	for _, e := range edges {
		if !inSet[e.FromNodeID] || !inSet[e.ToNodeID] || e.FromNodeID == e.ToNodeID {
			continue
		}
		k := e.FromNodeID + "->" + e.ToNodeID
		if edgeSeen[k] {
			continue
		}
		edgeSeen[k] = true
		inDegree[e.FromNodeID]++
		dependents[e.ToNodeID] = append(dependents[e.ToNodeID], e.FromNodeID)
	}

	var waves [][]string
	processed := 0
	var current []string
	for _, id := range unique {
		if inDegree[id] == 0 {
			current = append(current, id)
		}
	}
	for len(current) > 0 {
		sort.Strings(current)
		waves = append(waves, current)
		processed += len(current)
		var next []string
		for _, parent := range current {
			for _, child := range dependents[parent] {
				inDegree[child]--
				if inDegree[child] == 0 {
					next = append(next, child)
				}
			}
		}
		current = next
	}
	if processed != len(unique) {
		var stuck []string
		for _, id := range unique {
			if inDegree[id] > 0 {
				stuck = append(stuck, id)
			}
		}
		sort.Strings(stuck)
		return nil, protocol.NewError(
			protocol.ErrCycleDetected,
			fmt.Sprintf("dependency cycle detected among %d node(s): %v", len(stuck), stuck),
			false,
			"break the cyclic $ref or explicit dependency between the listed nodes",
			map[string]any{"cycle_nodes": stuck},
		)
	}
	return waves, nil
}

// TopoSort returns a deterministic dependency-first ordering of nodeIDs.
func TopoSort(nodeIDs []string, edges []store.Edge) ([]string, error) {
	waves, err := ComputeWaves(nodeIDs, edges)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(nodeIDs))
	for _, w := range waves {
		out = append(out, w...)
	}
	return out, nil
}

// ReverseWaves reverses wave order for safe child-before-parent deletion / teardown.
func ReverseWaves(waves [][]string) [][]string {
	out := make([][]string, len(waves))
	for i := range waves {
		cp := make([]string, len(waves[len(waves)-1-i]))
		copy(cp, waves[len(waves)-1-i])
		out[i] = cp
	}
	return out
}

// TransitiveUpstream returns all upstream dependencies of startIDs (excluding startIDs themselves).
func TransitiveUpstream(startIDs []string, edges []store.Edge) []string {
	adj := make(map[string][]string)
	for _, e := range edges {
		adj[e.FromNodeID] = append(adj[e.FromNodeID], e.ToNodeID)
	}
	return bfsExcludingStart(startIDs, adj)
}

// TransitiveDownstream returns all downstream dependents of startIDs (excluding startIDs themselves).
func TransitiveDownstream(startIDs []string, edges []store.Edge) []string {
	adj := make(map[string][]string)
	for _, e := range edges {
		adj[e.ToNodeID] = append(adj[e.ToNodeID], e.FromNodeID)
	}
	return bfsExcludingStart(startIDs, adj)
}

func bfsExcludingStart(startIDs []string, adj map[string][]string) []string {
	startSet := make(map[string]bool, len(startIDs))
	visited := make(map[string]bool, len(startIDs))
	queue := make([]string, 0, len(startIDs))
	for _, id := range startIDs {
		if id == "" || startSet[id] {
			continue
		}
		startSet[id] = true
		visited[id] = true
		queue = append(queue, id)
	}
	var out []string
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nxt := range adj[cur] {
			if visited[nxt] {
				continue
			}
			visited[nxt] = true
			out = append(out, nxt)
			queue = append(queue, nxt)
		}
	}
	sort.Strings(out)
	return out
}
