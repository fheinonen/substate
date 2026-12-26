package blueprint

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/fheinonen/substate/v2/internal/projection"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/tx"
)

// TFModuleEvaluator is an optional override hook for testing Module-Backed Blueprints
// without shelling out to `tofu`/`terraform`. When nil, expandTFModuleBlueprint runs
// `tofu` (or `terraform`) in an isolated temp workspace.
var TFModuleEvaluator func(ctx context.Context, src *ModuleSource, vars map[string]any) (string, error)

func expandTFModuleBlueprint(ctx context.Context, eng *tx.Engine, sp *Spec, instance string, resolvedParams map[string]any) ([]renderedNode, map[string]any, error) {
	src := sp.Source
	if src == nil {
		return nil, nil, protocol.NewError(protocol.ErrInvalidArgument, "missing tfmodule source spec", false, "provide source spec", nil)
	}

	// Merge static platform vars + mapped blueprint parameters.
	modVars := make(map[string]any, len(src.StaticVars)+len(resolvedParams))
	for k, v := range src.StaticVars {
		modVars[k] = v
	}
	for k, v := range resolvedParams {
		// Skip internal substate routing params unless explicitly mapped in VarMap.
		if (k == "account_id" || k == "region") && (src.VarMap == nil || src.VarMap[k] == "") {
			continue
		}
		targetVar := k
		if src.VarMap != nil && src.VarMap[k] != "" {
			targetVar = src.VarMap[k]
		}
		modVars[targetVar] = v
	}

	var showJSON string
	var err error
	switch {
	case strings.TrimSpace(src.EvaluatedJSON) != "":
		showJSON = src.EvaluatedJSON
	case TFModuleEvaluator != nil:
		showJSON, err = TFModuleEvaluator(ctx, src, modVars)
		if err != nil {
			return nil, nil, err
		}
	default:
		showJSON, err = runTFModulePlanJSON(ctx, src, modVars)
		if err != nil {
			return nil, nil, err
		}
	}

	prefix := src.NodePrefix
	if prefix == "" {
		prefix = fmt.Sprintf("bp.%s.%s.", sp.BlueprintID, instance)
	} else {
		vars := paramsToStringMap(resolvedParams)
		vars["instance"] = instance
		vars["blueprint_id"] = sp.BlueprintID
		prefix = substString(prefix, vars)
	}

	patches, err := projection.ParseEvaluatedTFJSON(ctx, eng, []byte(showJSON), prefix, src.ProviderKey)
	if err != nil {
		return nil, nil, err
	}

	accountID, _ := resolvedParams["account_id"].(string)
	region, _ := resolvedParams["region"].(string)

	nodes := make([]renderedNode, 0, len(patches))
	for _, p := range patches {
		var locked []string
		if src.LockedAttrs != nil {
			locked = append(locked, src.LockedAttrs["*"]...)
			locked = append(locked, src.LockedAttrs[p.TypeName]...)
		}
		locked = dedupSortedSlice(locked)

		nodes = append(nodes, renderedNode{
			NodeID:       p.NodeID,
			AccountID:    accountID,
			Region:       region,
			ProviderKey:  p.ProviderKey,
			TypeName:     p.TypeName,
			Config:       p.Config,
			ExplicitDeps: p.ExplicitDeps,
			LockedAttrs:  locked,
			Annotations: []AnnotationTemplate{
				{Key: "blueprint_source", Value: "tfmodule:" + src.Source, Pinned: false},
			},
		})
	}

	// Build composable blueprint outputs (from OutputMap and/or Spec.Outputs).
	outputs := make(map[string]any)
	baseVars := paramsToStringMap(resolvedParams)
	baseVars["instance"] = instance
	baseVars["node_prefix"] = prefix
	for k, v := range sp.Outputs {
		outputs[k] = substAny(v, baseVars)
	}
	for outName, targetExpr := range src.OutputMap {
		// Format: "<resource_addr>.<attr>" e.g. "module.target.aws_vpc.this.id" or "aws_vpc.this.id"
		if dot := strings.LastIndexByte(targetExpr, '.'); dot > 0 && dot < len(targetExpr)-1 {
			rawAddr := targetExpr[:dot]
			attr := targetExpr[dot+1:]
			// Match either exact rawAddr or module.target.<rawAddr> (how our wrapper instantiates the module).
			matchedNodeID := ""
			for _, p := range patches {
				if p.RawAddress == rawAddr || p.RawAddress == "module.target."+rawAddr {
					matchedNodeID = p.NodeID
					break
				}
			}
			if matchedNodeID == "" {
				matchedNodeID = prefix + rawAddr
			}
			outputs[outName] = map[string]any{"$ref": matchedNodeID, "attr": attr}
		}
	}
	if len(outputs) == 0 {
		outputs = nil
	}

	return nodes, outputs, nil
}

// runTFModulePlanJSON evaluates an existing Terraform/OpenTofu module inside an isolated temporary
// directory using `tofu` (or `terraform`) and returns `show -json tfplan` output.
func runTFModulePlanJSON(ctx context.Context, src *ModuleSource, vars map[string]any) (string, error) {
	tool := src.Tool
	if tool == "" {
		if _, err := exec.LookPath("tofu"); err == nil {
			tool = "tofu"
		} else if _, err := exec.LookPath("terraform"); err == nil {
			tool = "terraform"
		} else {
			return "", protocol.NewError(protocol.ErrInvalidArgument, "neither 'tofu' nor 'terraform' binary found in PATH for tfmodule blueprint evaluation", false, "install OpenTofu/Terraform or supply source.evaluated_json", nil)
		}
	}

	modSource := src.Source
	// Resolve local relative paths to absolute paths before moving into temp dir!
	if strings.HasPrefix(modSource, "./") || strings.HasPrefix(modSource, "../") || strings.HasPrefix(modSource, "/") {
		abs, err := filepath.Abs(modSource)
		if err != nil {
			return "", err
		}
		modSource = abs
	}

	tmpDir, err := os.MkdirTemp("", "substate-tfmod-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)

	var hcl strings.Builder
	if src.ProviderKey != "" && len(src.ProviderConfig) > 0 {
		hcl.WriteString(fmt.Sprintf("provider %q {\n", src.ProviderKey))
		pKeys := sortedMapKeys(src.ProviderConfig)
		for _, k := range pKeys {
			hcl.WriteString(fmt.Sprintf("  %s = %s\n", k, hclLiteral(src.ProviderConfig[k])))
		}
		hcl.WriteString("}\n\n")
	}

	hcl.WriteString("module \"target\" {\n")
	hcl.WriteString(fmt.Sprintf("  source = %q\n", modSource))
	for _, k := range sortedMapKeys(vars) {
		hcl.WriteString(fmt.Sprintf("  %s = %s\n", k, hclLiteral(vars[k])))
	}
	hcl.WriteString("}\n")

	if err := os.WriteFile(filepath.Join(tmpDir, "main.tf"), []byte(hcl.String()), 0o600); err != nil {
		return "", err
	}

	runCmd := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, tool, args...)
		cmd.Dir = tmpDir
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return "", protocol.NewError(
				protocol.ErrProviderDiagnostic,
				fmt.Sprintf("%s %s failed: %v (%s)", tool, strings.Join(args, " "), err, strings.TrimSpace(stderr.String())),
				false,
				"verify tfmodule source, provider plugins, and variable bindings",
				map[string]any{"stderr": strings.TrimSpace(stderr.String())},
			)
		}
		return stdout.String(), nil
	}

	if _, err := runCmd("init", "-input=false", "-no-color", "-backend=false"); err != nil {
		return "", err
	}
	if _, err := runCmd("plan", "-refresh=false", "-input=false", "-no-color", "-out=tfplan"); err != nil {
		return "", err
	}
	return runCmd("show", "-json", "tfplan")
}

func hclLiteral(v any) string {
	switch tv := v.(type) {
	case string:
		return strconv.Quote(tv)
	case bool:
		if tv {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(tv)
	case int64:
		return strconv.FormatInt(tv, 10)
	case float64:
		if tv == float64(int64(tv)) {
			return strconv.FormatInt(int64(tv), 10)
		}
		return strconv.FormatFloat(tv, 'f', -1, 64)
	default:
		// JSON is valid HCL2 expression syntax for lists and maps!
		b, _ := json.Marshal(tv)
		return string(b)
	}
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func dedupSortedSlice(in []string) []string {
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
