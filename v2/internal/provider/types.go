package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// UnknownSentinelKey represents a Terraform unknown value (`{"$unknown": true}`).
const UnknownSentinelKey = "$unknown"

// AttrSchema describes a single attribute in an agent-friendly format.
type AttrSchema struct {
	Name        string                `json:"name"`
	Type        string                `json:"type"`
	Required    bool                  `json:"required,omitempty"`
	Optional    bool                  `json:"optional,omitempty"`
	Computed    bool                  `json:"computed,omitempty"`
	Sensitive   bool                  `json:"sensitive,omitempty"`
	ForceNew    bool                  `json:"force_new,omitempty"`
	Description string                `json:"description,omitempty"`
	Nested      map[string]AttrSchema `json:"nested,omitempty"`
}

// ResourceSchema is the compact, machine-readable schema returned by `schema.describe`.
type ResourceSchema struct {
	ProviderKey string                `json:"provider_key"`
	TypeName    string                `json:"type_name"`
	Version     int64                 `json:"version"`
	Attributes  map[string]AttrSchema `json:"attributes"`
	Sensitive   []string              `json:"sensitive_attrs,omitempty"`
	ForceNew    []string              `json:"force_new_attrs,omitempty"`
	Required    []string              `json:"required_attrs,omitempty"`
}

// ValidationIssue describes a single schema validation failure for an agent to fix.
type ValidationIssue struct {
	Path    string `json:"path"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

// ValidationResult is returned by `ValidateConfig`.
type ValidationResult struct {
	Valid  bool              `json:"valid"`
	Issues []ValidationIssue `json:"issues,omitempty"`
}

// OpenConfig configures a provider instance (either real plugin binary or in-memory).
type OpenConfig struct {
	ProviderKey string            `json:"provider_key"`
	BinaryPath  string            `json:"binary_path,omitempty"`
	Args        []string          `json:"args,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	Config      map[string]any    `json:"config,omitempty"`
	Version     string            `json:"version,omitempty"`
}

type ReadRequest struct {
	ProviderKey     string         `json:"provider_key"`
	TypeName        string         `json:"type_name"`
	CurrentState    map[string]any `json:"current_state"`
	Private         []byte         `json:"private,omitempty"`
	CurrentIdentity map[string]any `json:"current_identity,omitempty"`
}

type ReadResponse struct {
	NewState    map[string]any `json:"new_state"` // nil if deleted remotely
	Private     []byte         `json:"private,omitempty"`
	NewIdentity map[string]any `json:"new_identity,omitempty"`
	Diagnostics []Diagnostic   `json:"diagnostics,omitempty"`
}

type PlanRequest struct {
	ProviderKey   string         `json:"provider_key"`
	TypeName      string         `json:"type_name"`
	PriorState    map[string]any `json:"prior_state,omitempty"`
	Config        map[string]any `json:"config,omitempty"`
	PriorPrivate  []byte         `json:"prior_private,omitempty"`
	PriorIdentity map[string]any `json:"prior_identity,omitempty"`
}

type PlanResponse struct {
	PlannedState    map[string]any `json:"planned_state,omitempty"`
	RequiresReplace []string       `json:"requires_replace,omitempty"`
	SensitiveAttrs  []string       `json:"sensitive_attrs,omitempty"`
	PlannedPrivate  []byte         `json:"planned_private,omitempty"`
	PlannedIdentity map[string]any `json:"planned_identity,omitempty"`
	SchemaVersion   int64          `json:"schema_version"`
	Diagnostics     []Diagnostic   `json:"diagnostics,omitempty"`
}

type ApplyRequest struct {
	ProviderKey     string         `json:"provider_key"`
	TypeName        string         `json:"type_name"`
	PriorState      map[string]any `json:"prior_state,omitempty"`
	PlannedState    map[string]any `json:"planned_state,omitempty"`
	Config          map[string]any `json:"config,omitempty"`
	PlannedPrivate  []byte         `json:"planned_private,omitempty"`
	PlannedIdentity map[string]any `json:"planned_identity,omitempty"`
}

type ApplyResponse struct {
	NewState    map[string]any `json:"new_state,omitempty"`
	Private     []byte         `json:"private,omitempty"`
	NewIdentity map[string]any `json:"new_identity,omitempty"`
	Diagnostics []Diagnostic   `json:"diagnostics,omitempty"`
}

type Diagnostic struct {
	Severity string `json:"severity"` // "error" | "warning"
	Summary  string `json:"summary"`
	Detail   string `json:"detail,omitempty"`
	AttrPath string `json:"attr_path,omitempty"`
}

func HasErrorDiag(diags []Diagnostic) (bool, *Diagnostic) {
	for i := range diags {
		if strings.EqualFold(diags[i].Severity, "error") {
			return true, &diags[i]
		}
	}
	return false, nil
}

// Manager is the unified in-process provider interface implemented by both
// real Terraform v5/v6 gRPC plugin pools and the deterministic MemoryManager.
type Manager interface {
	Open(ctx context.Context, cfg OpenConfig) error
	ListTypes(ctx context.Context, providerKey string) ([]string, error)
	DescribeSchema(ctx context.Context, providerKey, typeName string) (*ResourceSchema, error)
	ValidateConfig(ctx context.Context, providerKey, typeName string, cfg map[string]any) (*ValidationResult, error)
	Read(ctx context.Context, req ReadRequest) (*ReadResponse, error)
	Plan(ctx context.Context, req PlanRequest) (*PlanResponse, error)
	Apply(ctx context.Context, req ApplyRequest) (*ApplyResponse, error)
	Close(ctx context.Context) error
}

// ValidateAgainstSchema validates a resource config map against a ResourceSchema,
// allowing `{"$ref": ...}` and `{"$unknown": true}` placeholders while catching
// unknown attributes, read-only computed overrides, missing required fields, and basic type mismatches.
func ValidateAgainstSchema(schema *ResourceSchema, cfg map[string]any) *ValidationResult {
	res := &ValidationResult{Valid: true}
	if schema == nil {
		return res
	}
	// 1. Check unknown attributes & read-only computed attributes & basic types.
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		attr, ok := schema.Attributes[k]
		if !ok {
			res.Valid = false
			res.Issues = append(res.Issues, ValidationIssue{
				Path:    k,
				Message: fmt.Sprintf("unknown attribute %q on %s", k, schema.TypeName),
				Hint:    fmt.Sprintf("call schema.describe(%q) for valid attributes", schema.TypeName),
			})
			continue
		}
		v := cfg[k]
		if v == nil {
			continue
		}
		if attr.Computed && !attr.Optional && !attr.Required {
			res.Valid = false
			res.Issues = append(res.Issues, ValidationIssue{
				Path:    k,
				Message: fmt.Sprintf("attribute %q is computed (read-only) and cannot be set in config", k),
				Hint:    "remove this attribute from the patch payload",
			})
			continue
		}
		if isPlaceholderVal(v) {
			continue
		}
		if errMsg := checkAttrType(attr.Type, v); errMsg != "" {
			res.Valid = false
			res.Issues = append(res.Issues, ValidationIssue{
				Path:    k,
				Message: errMsg,
				Hint:    fmt.Sprintf("expected type %s", attr.Type),
			})
		}
	}

	// 2. Check missing required attributes.
	for _, reqName := range schema.Required {
		v, exists := cfg[reqName]
		if !exists || v == nil {
			res.Valid = false
			res.Issues = append(res.Issues, ValidationIssue{
				Path:    reqName,
				Message: fmt.Sprintf("missing required attribute %q on %s", reqName, schema.TypeName),
				Hint:    fmt.Sprintf("provide %q (%s)", reqName, schema.Attributes[reqName].Type),
			})
		}
	}
	return res
}

func isPlaceholderVal(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	if _, hasRef := m["$ref"]; hasRef {
		return true
	}
	if _, hasUnk := m[UnknownSentinelKey]; hasUnk {
		return true
	}
	if _, hasConcat := m["$concat"]; hasConcat {
		return true
	}
	return false
}

func checkAttrType(expected string, v any) string {
	switch {
	case expected == "string":
		if _, ok := v.(string); !ok {
			return fmt.Sprintf("expected string, got %T", v)
		}
	case expected == "bool":
		if _, ok := v.(bool); !ok {
			return fmt.Sprintf("expected bool, got %T", v)
		}
	case expected == "number":
		switch v.(type) {
		case int, int64, float64, json.Number:
		default:
			return fmt.Sprintf("expected number, got %T", v)
		}
	case strings.HasPrefix(expected, "map(") || strings.HasPrefix(expected, "object("):
		if _, ok := v.(map[string]any); !ok {
			return fmt.Sprintf("expected object/map, got %T", v)
		}
	case strings.HasPrefix(expected, "list(") || strings.HasPrefix(expected, "set("):
		if _, ok := v.([]any); !ok {
			return fmt.Sprintf("expected list/array, got %T", v)
		}
	}
	return ""
}

func DeepCloneMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	raw, err := json.Marshal(src)
	if err != nil {
		return nil
	}
	var dst map[string]any
	_ = json.Unmarshal(raw, &dst)
	return dst
}
