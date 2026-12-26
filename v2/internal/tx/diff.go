package tx

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/fheinonen/substate/v2/internal/provider"
)

// SensitiveMask is the canonical placeholder used whenever a provider-schema sensitive value is redacted.
const SensitiveMask = "(sensitive value)"

// AttrDiff describes a single deterministic attribute change between prior and planned state.
type AttrDiff struct {
	Path      string `json:"path"`
	Op        string `json:"op"` // "+" | "-" | "~"
	Old       any    `json:"old,omitempty"`
	New       any    `json:"new,omitempty"`
	Sensitive bool   `json:"sensitive,omitempty"`
	ForceNew  bool   `json:"force_new,omitempty"`
	Unknown   bool   `json:"unknown,omitempty"`
}

// MaskMap returns a deep copy of src with every sensitive attribute replaced by "(sensitive value)".
func MaskMap(src map[string]any, sensitiveAttrs []string) map[string]any {
	if src == nil {
		return nil
	}
	cp := provider.DeepCloneMap(src)
	if len(sensitiveAttrs) == 0 {
		return cp
	}
	sensSet := toStringSet(sensitiveAttrs)
	maskWalk("", cp, sensSet)
	return cp
}

func maskWalk(prefix string, m map[string]any, sensSet map[string]bool) {
	for k, v := range m {
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		if sensSet[k] || sensSet[full] {
			if v != nil {
				m[k] = SensitiveMask
			}
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			maskWalk(full, sub, sensSet)
		}
	}
}

// ComputeDiff calculates deterministic, sensitive-masked attribute diffs between prior and planned states.
func ComputeDiff(prior, planned map[string]any, requiresReplace, sensitiveAttrs []string) ([]AttrDiff, []string, string) {
	repSet := toStringSet(requiresReplace)
	sensSet := toStringSet(sensitiveAttrs)

	keySet := make(map[string]bool)
	for k := range prior {
		keySet[k] = true
	}
	for k := range planned {
		keySet[k] = true
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var diffs []AttrDiff
	var changed []string
	var lines []string

	for _, k := range keys {
		oldVal, hasOld := prior[k]
		newVal, hasNew := planned[k]
		if !hasOld && (newVal == nil) {
			continue
		}
		if !hasNew && (oldVal == nil) {
			continue
		}
		isUnk := isUnknownVal(newVal)
		isSens := sensSet[k]
		isForce := repSet[k]

		if !isUnk && hasOld && hasNew && valuesEquivalent(oldVal, newVal) {
			continue
		}

		op := "~"
		if !hasOld || oldVal == nil {
			op = "+"
		} else if !hasNew || newVal == nil {
			op = "-"
		}

		displayOld := oldVal
		displayNew := newVal
		if isUnk {
			displayNew = "(known after apply)"
		}
		if isSens {
			if displayOld != nil {
				displayOld = SensitiveMask
			}
			if displayNew != nil && !isUnk {
				displayNew = SensitiveMask
			}
		}

		diffs = append(diffs, AttrDiff{
			Path:      k,
			Op:        op,
			Old:       displayOld,
			New:       displayNew,
			Sensitive: isSens,
			ForceNew:  isForce,
			Unknown:   isUnk,
		})
		changed = append(changed, k)

		suffix := ""
		if isForce {
			suffix = " # forces replacement"
		}
		switch op {
		case "+":
			lines = append(lines, fmt.Sprintf("  + %s = %v%s", k, formatDiffVal(displayNew), suffix))
		case "-":
			lines = append(lines, fmt.Sprintf("  - %s = %v%s", k, formatDiffVal(displayOld), suffix))
		default:
			lines = append(lines, fmt.Sprintf("  ~ %s = %v -> %v%s", k, formatDiffVal(displayOld), formatDiffVal(displayNew), suffix))
		}
	}
	return diffs, changed, strings.Join(lines, "\n")
}

func isUnknownVal(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	u, exists := m[provider.UnknownSentinelKey]
	if !exists {
		return false
	}
	b, ok := u.(bool)
	return ok && b
}

func valuesEquivalent(a, b any) bool {
	if reflect.DeepEqual(a, b) {
		return true
	}
	af, aok := asFloat64(a)
	bf, bok := asFloat64(b)
	if aok && bok {
		return af == bf
	}
	return false
}

func asFloat64(v any) (float64, bool) {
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

func formatDiffVal(v any) string {
	switch x := v.(type) {
	case string:
		if x == SensitiveMask || x == "(known after apply)" {
			return x
		}
		return fmt.Sprintf("%q", x)
	default:
		return fmt.Sprintf("%v", v)
	}
}

func toStringSet(in []string) map[string]bool {
	m := make(map[string]bool, len(in))
	for _, s := range in {
		if s != "" {
			m[s] = true
		}
	}
	return m
}
