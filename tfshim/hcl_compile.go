package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
)

const (
	substateRefPrefix = "__SUBSTATE_REF_OPEN__"
	substateRefSep    = "__SUBSTATE_REF_SEP__"
	substateRefSuffix = "__SUBSTATE_REF_CLOSE__"
)

func makeRefVal(nodeID, attrPath string) cty.Value {
	return cty.StringVal(substateRefPrefix + nodeID + substateRefSep + attrPath + substateRefSuffix)
}

func parseRefSentinel(s string) (string, string, bool) {
	if !strings.HasPrefix(s, substateRefPrefix) || !strings.HasSuffix(s, substateRefSuffix) {
		return "", "", false
	}
	inner := s[len(substateRefPrefix) : len(s)-len(substateRefSuffix)]
	// Ensure there isn't a second embedded ref inside this string.
	if strings.Contains(inner, substateRefPrefix) || strings.Contains(inner, substateRefSuffix) {
		return "", "", false
	}
	idx := strings.Index(inner, substateRefSep)
	if idx <= 0 || idx+len(substateRefSep) >= len(inner) {
		return "", "", false
	}
	return inner[:idx], inner[idx+len(substateRefSep):], true
}

func splitEmbeddedRefs(s string) ([]any, bool) {
	if !strings.Contains(s, substateRefPrefix) {
		return nil, false
	}
	var parts []any
	rest := s
	found := false
	for len(rest) > 0 {
		openIdx := strings.Index(rest, substateRefPrefix)
		if openIdx < 0 {
			parts = append(parts, rest)
			break
		}
		if openIdx > 0 {
			parts = append(parts, rest[:openIdx])
		}
		afterOpen := rest[openIdx+len(substateRefPrefix):]
		closeIdx := strings.Index(afterOpen, substateRefSuffix)
		if closeIdx < 0 {
			parts = append(parts, rest[openIdx:])
			break
		}
		inner := afterOpen[:closeIdx]
		sepIdx := strings.Index(inner, substateRefSep)
		if sepIdx > 0 && sepIdx+len(substateRefSep) < len(inner) {
			parts = append(parts, map[string]any{
				"$ref": inner[:sepIdx],
				"attr": inner[sepIdx+len(substateRefSep):],
			})
			found = true
		} else {
			parts = append(parts, rest[openIdx:openIdx+len(substateRefPrefix)+closeIdx+len(substateRefSuffix)])
		}
		rest = afterOpen[closeIdx+len(substateRefSuffix):]
	}
	return parts, found
}

// CompileHCLParams configures native HCL2 -> Graph IR v1 JSON compilation.
type CompileHCLParams struct {
	Dir          string            `json:"dir"`
	ProviderBin  string            `json:"provider_bin"`
	ProviderBins map[string]string `json:"provider_bins,omitempty"`
	ProviderKey  string            `json:"provider_key,omitempty"`
	AccountID    string            `json:"account_id"`
	Region       string            `json:"region"`
	S3PathStyle  bool              `json:"s3_path_style,omitempty"`
	Vars         map[string]string `json:"vars,omitempty"`
	VarFiles     []string          `json:"var_files,omitempty"`
	DataStates   map[string]any    `json:"data_states,omitempty"`
}

// CompileHCLResult is returned by the `hcl.compile` JSON-RPC method.
type CompileHCLResult struct {
	IRJSON    string `json:"ir_json"`
	NodeCount int    `json:"node_count"`
}

type irDocument struct {
	IRVersion int                   `json:"ir_version"`
	Providers map[string]irProvider `json:"providers"`
	Nodes     []irNode              `json:"nodes"`
	Moves     []irMove              `json:"moves,omitempty"`
	Imports   []irImport            `json:"imports,omitempty"`
	Removed   []irRemoved           `json:"removed,omitempty"`
	Checks    []irCheck             `json:"checks,omitempty"`
	Outputs   []irOutput            `json:"outputs,omitempty"`
	NeedsData []string              `json:"needs_data,omitempty"`
}

type irOutput struct {
	Name        string `json:"name"`
	Value       any    `json:"value"`
	Sensitive   bool   `json:"sensitive,omitempty"`
	Description string `json:"description,omitempty"`
}

type irProvider struct {
	Binary  string         `json:"binary"`
	Source  string         `json:"source,omitempty"`
	Version string         `json:"version,omitempty"`
	Config  map[string]any `json:"config"`
}

type irNode struct {
	ID          string         `json:"id"`
	Kind        string         `json:"kind,omitempty"`
	AccountID   string         `json:"account_id"`
	Region      string         `json:"region"`
	ProviderKey string         `json:"provider_key"`
	Type        string         `json:"type"`
	Config      map[string]any `json:"config"`
	DependsOn   []string       `json:"depends_on,omitempty"`
	Lifecycle   *irLifecycle   `json:"lifecycle,omitempty"`
}

type tfModulesManifest struct {
	Modules []struct {
		Key    string `json:"Key"`
		Source string `json:"Source"`
		Dir    string `json:"Dir"`
	} `json:"Modules"`
}

type requiredProviderSpec struct {
	Source  string
	Version string
}

type configuredProviderSpec struct {
	LocalName string
	Alias     string
	Config    map[string]any
}

type hclCompiler struct {
	rootDir             string
	explicitProviderKey string
	accountID           string
	region              string
	manifest            map[string]string // module key -> dir (from .terraform/modules/modules.json)
	lockVersions        map[string]string // normalized source -> locked version (from .terraform.lock.hcl)
	dataStates          map[string]any    // pre-resolved data.* node states for two-phase compilation
	needsData           map[string]bool   // data node IDs required to expand count/for_each
	fileBytes           map[string][]byte // parsed filename -> raw source bytes (for $hcl_expr extraction)
	requiredProviders   map[string]requiredProviderSpec
	configuredProviders map[string]*configuredProviderSpec // provRef ("aws" or "aws.west") -> config
	usedProviders       map[string]string                  // provRef -> localName
	currentModDir       string
	currentProviderMap  map[string]string
	nodes               []irNode
	moves               []irMove
	imports             []irImport
	removed             []irRemoved
	checks              []irCheck
	outputs             []irOutput
}

type parsedModule struct {
	dir        string
	variables  []*hcl.Block
	locals     []*hcl.Block
	resources  []*hcl.Block
	datas      []*hcl.Block
	ephemerals []*hcl.Block
	modules    []*hcl.Block
	outputs    []*hcl.Block
	providers  []*hcl.Block
	terraforms []*hcl.Block
	moveds     []*hcl.Block
	imports    []*hcl.Block
	removeds   []*hcl.Block
	checks     []*hcl.Block
}

type instanceMode int

const (
	instSingle instanceMode = iota
	instCount
	instForEach
)

type expandedInstance struct {
	indexInt  int
	indexKey  string
	eachVal   cty.Value
	fullAddr  string
	shortAddr string
}

type blockInventory struct {
	kind      string // "resource", "data", "ephemeral", "module"
	resType   string // for resource/data/ephemeral
	name      string // local label name
	block     *hcl.Block
	mode      instanceMode
	instances []expandedInstance
}

var topLevelSchema = &hcl.BodySchema{
	Blocks: []hcl.BlockHeaderSchema{
		{Type: "variable", LabelNames: []string{"name"}},
		{Type: "locals"},
		{Type: "resource", LabelNames: []string{"type", "name"}},
		{Type: "data", LabelNames: []string{"type", "name"}},
		{Type: "ephemeral", LabelNames: []string{"type", "name"}},
		{Type: "module", LabelNames: []string{"name"}},
		{Type: "output", LabelNames: []string{"name"}},
		{Type: "provider", LabelNames: []string{"name"}},
		{Type: "terraform"},
		{Type: "moved"},
		{Type: "import"},
		{Type: "removed"},
		{Type: "check", LabelNames: []string{"name"}},
	},
}

// CompileHCLDir compiles a Terraform/OpenTofu HCL2 directory (including local & remote
// modules, lockfiles, overrides, variable type constraints/optional defaults/validations,
// locals, count, for_each, dynamic blocks, lifecycle, moved/import/removed/check blocks,
// ephemeral resources, deferred $hcl_expr expressions, provider::* functions, and
// two-phase data-backed expansion) directly into deterministic substate Graph IR v1 JSON.
func CompileHCLDir(params CompileHCLParams) ([]byte, int, error) {
	if params.Dir == "" {
		return nil, 0, fmt.Errorf("hcl compile: dir is required")
	}
	absRoot, err := filepath.Abs(params.Dir)
	if err != nil {
		return nil, 0, fmt.Errorf("hcl compile: abs dir: %w", err)
	}
	acct := params.AccountID
	if acct == "" {
		acct = "111122223333"
	}
	reg := params.Region
	if reg == "" {
		reg = "eu-north-1"
	}
	c := &hclCompiler{
		rootDir:             absRoot,
		explicitProviderKey: params.ProviderKey,
		accountID:           acct,
		region:              reg,
		manifest:            loadModulesManifest(absRoot),
		lockVersions:        loadProviderLockfile(absRoot),
		dataStates:          params.DataStates,
		needsData:           make(map[string]bool),
		fileBytes:           make(map[string][]byte),
		requiredProviders:   make(map[string]requiredProviderSpec),
		configuredProviders: make(map[string]*configuredProviderSpec),
		usedProviders:       make(map[string]string),
	}

	rootVars, err := loadRootVarOverrides(absRoot, params.VarFiles, params.Vars)
	if err != nil {
		return nil, 0, err
	}

	if _, _, err := c.compileModule(absRoot, "", "", rootVars, nil); err != nil {
		return nil, 0, err
	}

	// Deterministic node ordering for stable SHA-256 idempotency fingerprints.
	sort.Slice(c.nodes, func(i, j int) bool {
		return c.nodes[i].ID < c.nodes[j].ID
	})

	// Build provider map for every provider referenced by nodes (or configured in root if graph is empty).
	provRefs := make([]string, 0, len(c.usedProviders))
	for ref := range c.usedProviders {
		provRefs = append(provRefs, ref)
	}
	if len(provRefs) == 0 {
		if len(c.configuredProviders) > 0 {
			for ref := range c.configuredProviders {
				provRefs = append(provRefs, ref)
			}
		} else {
			provRefs = append(provRefs, "aws")
			c.usedProviders["aws"] = "aws"
		}
	}
	sort.Strings(provRefs)

	irProviders := make(map[string]irProvider, len(provRefs))
	for _, ref := range provRefs {
		localName := c.usedProviders[ref]
		if localName == "" {
			localName = providerLocalName(ref)
		}
		pkey := c.providerKeyForRef(ref)

		source := "hashicorp/" + localName
		version := ""
		if req, ok := c.requiredProviders[localName]; ok {
			if req.Source != "" {
				source = req.Source
			}
			version = req.Version
		}
		// `.terraform.lock.hcl` pins the exact provider version when present.
		if lockedVer, ok := c.lockVersions[normalizeProviderSource(source, localName)]; ok && lockedVer != "" {
			version = lockedVer
		}

		bin := ""
		if b, ok := params.ProviderBins[ref]; ok && b != "" {
			bin = b
		} else if b, ok := params.ProviderBins[localName]; ok && b != "" {
			bin = b
		} else if params.ProviderBin != "" && (len(provRefs) == 1 || localName == "aws") {
			bin = params.ProviderBin
		}

		cfg := make(map[string]any)
		if cp, ok := c.configuredProviders[ref]; ok && cp != nil {
			for k, v := range cp.Config {
				cfg[k] = v
			}
		}
		if localName == "aws" {
			if _, hasReg := cfg["region"]; !hasReg {
				cfg["region"] = reg
			}
			if params.S3PathStyle {
				cfg["s3_use_path_style"] = true
			}
		}

		irProviders[pkey] = irProvider{
			Binary:  bin,
			Source:  source,
			Version: version,
			Config:  cfg,
		}
	}

	var needsDataSlice []string
	for id := range c.needsData {
		needsDataSlice = append(needsDataSlice, id)
	}
	sort.Strings(needsDataSlice)

	sort.Slice(c.outputs, func(i, j int) bool {
		return c.outputs[i].Name < c.outputs[j].Name
	})

	doc := irDocument{
		IRVersion: 1,
		Providers: irProviders,
		Nodes:     c.nodes,
		Moves:     c.moves,
		Imports:   c.imports,
		Removed:   c.removed,
		Checks:    c.checks,
		Outputs:   c.outputs,
		NeedsData: needsDataSlice,
	}
	if doc.Nodes == nil {
		doc.Nodes = []irNode{}
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, 0, err
	}
	encoded = append(encoded, '\n')
	return encoded, len(doc.Nodes), nil
}

func loadModulesManifest(rootDir string) map[string]string {
	out := make(map[string]string)
	p := filepath.Join(rootDir, ".terraform", "modules", "modules.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		return out
	}
	var m tfModulesManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return out
	}
	for _, entry := range m.Modules {
		if entry.Key != "" && entry.Dir != "" {
			out[entry.Key] = entry.Dir
		}
	}
	return out
}

func loadRootVarOverrides(rootDir string, extraFiles []string, cliVars map[string]string) (map[string]cty.Value, error) {
	vals := make(map[string]cty.Value)

	// 1. TF_VAR_* environment variables (lowest override precedence, matching Terraform).
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "TF_VAR_") {
			continue
		}
		eq := strings.IndexByte(kv, '=')
		if eq <= len("TF_VAR_") {
			continue
		}
		name := kv[len("TF_VAR_"):eq]
		raw := kv[eq+1:]
		vals[name] = parseLooseVarString(raw)
	}

	// 2. terraform.tfvars, terraform.tfvars.json, *.auto.tfvars, *.auto.tfvars.json
	var tfvarFiles []string
	if _, err := os.Stat(filepath.Join(rootDir, "terraform.tfvars")); err == nil {
		tfvarFiles = append(tfvarFiles, filepath.Join(rootDir, "terraform.tfvars"))
	}
	if _, err := os.Stat(filepath.Join(rootDir, "terraform.tfvars.json")); err == nil {
		tfvarFiles = append(tfvarFiles, filepath.Join(rootDir, "terraform.tfvars.json"))
	}
	entries, _ := os.ReadDir(rootDir)
	var autos []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if strings.HasSuffix(n, ".auto.tfvars") || strings.HasSuffix(n, ".auto.tfvars.json") {
			autos = append(autos, filepath.Join(rootDir, n))
		}
	}
	sort.Strings(autos)
	tfvarFiles = append(tfvarFiles, autos...)
	tfvarFiles = append(tfvarFiles, extraFiles...)

	parser := hclparse.NewParser()
	for _, vf := range tfvarFiles {
		var f *hcl.File
		var diags hcl.Diagnostics
		if strings.HasSuffix(vf, ".json") {
			f, diags = parser.ParseJSONFile(vf)
		} else {
			f, diags = parser.ParseHCLFile(vf)
		}
		if diags.HasErrors() {
			return nil, fmt.Errorf("parse tfvars %s: %s", vf, diags.Error())
		}
		attrs, diags := f.Body.JustAttributes()
		if diags.HasErrors() {
			return nil, fmt.Errorf("read tfvars %s: %s", vf, diags.Error())
		}
		for k, attr := range attrs {
			v, diags := attr.Expr.Value(nil)
			if diags.HasErrors() {
				return nil, fmt.Errorf("eval tfvar %s in %s: %s", k, vf, diags.Error())
			}
			vals[k] = v
		}
	}

	// 3. Explicit CLI --var overrides (highest precedence).
	for k, raw := range cliVars {
		vals[k] = parseLooseVarString(raw)
	}
	return vals, nil
}

func parseLooseVarString(raw string) cty.Value {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "true" {
		return cty.True
	}
	if trimmed == "false" {
		return cty.False
	}
	if trimmed != "" && (trimmed[0] == '[' || trimmed[0] == '{') {
		var parsed any
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err == nil {
			if cv, err := inferDynamicCty(parsed); err == nil {
				return cv
			}
		}
	}
	if _, err := strconv.ParseFloat(trimmed, 64); err == nil && trimmed != "" {
		if nv, err := cty.ParseNumberVal(trimmed); err == nil {
			return nv
		}
	}
	return cty.StringVal(raw)
}

func (c *hclCompiler) parseModuleDir(dir string) (*parsedModule, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read hcl dir %s: %w", dir, err)
	}
	var regularFiles []string
	var overrideFiles []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if !strings.HasSuffix(n, ".tf") && !strings.HasSuffix(n, ".tf.json") {
			continue
		}
		full := filepath.Join(dir, n)
		if isOverrideFile(n) {
			overrideFiles = append(overrideFiles, full)
		} else {
			regularFiles = append(regularFiles, full)
		}
	}
	sort.Strings(regularFiles)
	sort.Strings(overrideFiles)
	if len(regularFiles) == 0 && len(overrideFiles) == 0 {
		return nil, fmt.Errorf("no .tf files found in %s", dir)
	}

	parser := hclparse.NewParser()
	pm := &parsedModule{dir: dir}
	parseFile := func(path string, isOverride bool) error {
		rawBytes, rerr := os.ReadFile(path)
		if rerr != nil {
			return fmt.Errorf("read %s: %w", path, rerr)
		}
		c.fileBytes[path] = rawBytes
		var f *hcl.File
		var diags hcl.Diagnostics
		if strings.HasSuffix(path, ".tf.json") {
			f, diags = parser.ParseJSON(rawBytes, path)
		} else {
			f, diags = parser.ParseHCL(rawBytes, path)
		}
		if diags.HasErrors() {
			return fmt.Errorf("parse %s: %s", path, diags.Error())
		}
		content, diags := f.Body.Content(topLevelSchema)
		if diags.HasErrors() {
			for _, d := range diags {
				if d.Severity == hcl.DiagError && (d.Summary == "Unsupported block type" || d.Summary == "Unsupported argument") {
					return fmt.Errorf("decode %s: %s (unsupported by native tfshim HCL2 compiler; set SUBSTATE_HCL_COMPILER=scripts/tofu-to-ir.py as a fallback for newly added OpenTofu syntax)", path, diags.Error())
				}
			}
			return fmt.Errorf("decode %s: %s", path, diags.Error())
		}
		for _, blk := range content.Blocks {
			switch blk.Type {
			case "variable":
				if isOverride {
					pm.variables = applyOverrideBlock(pm.variables, blk)
				} else {
					pm.variables = append(pm.variables, blk)
				}
			case "locals":
				pm.locals = append(pm.locals, blk)
			case "resource":
				if isOverride {
					pm.resources = applyOverrideBlock(pm.resources, blk)
				} else {
					pm.resources = append(pm.resources, blk)
				}
			case "data":
				if isOverride {
					pm.datas = applyOverrideBlock(pm.datas, blk)
				} else {
					pm.datas = append(pm.datas, blk)
				}
			case "ephemeral":
				if isOverride {
					pm.ephemerals = applyOverrideBlock(pm.ephemerals, blk)
				} else {
					pm.ephemerals = append(pm.ephemerals, blk)
				}
			case "module":
				if isOverride {
					pm.modules = applyOverrideBlock(pm.modules, blk)
				} else {
					pm.modules = append(pm.modules, blk)
				}
			case "output":
				if isOverride {
					pm.outputs = applyOverrideBlock(pm.outputs, blk)
				} else {
					pm.outputs = append(pm.outputs, blk)
				}
			case "provider":
				if isOverride {
					pm.providers = applyOverrideBlock(pm.providers, blk)
				} else {
					pm.providers = append(pm.providers, blk)
				}
			case "terraform":
				pm.terraforms = append(pm.terraforms, blk)
			case "moved":
				pm.moveds = append(pm.moveds, blk)
			case "import":
				pm.imports = append(pm.imports, blk)
			case "removed":
				pm.removeds = append(pm.removeds, blk)
			case "check":
				pm.checks = append(pm.checks, blk)
			}
		}
		return nil
	}

	for _, path := range regularFiles {
		if err := parseFile(path, false); err != nil {
			return nil, err
		}
	}
	for _, path := range overrideFiles {
		if err := parseFile(path, true); err != nil {
			return nil, err
		}
	}
	return pm, nil
}

// compileModule evaluates one module instance recursively and returns:
// 1. its evaluated outputs map (`output_name -> cty.Value`)
// 2. all node IDs created inside this module (for parent `depends_on = [module.foo]`).
func (c *hclCompiler) compileModule(
	modDir string,
	modAddrPrefix string, // "" for root, or "module.stack[\"eu-north-1/prod\"]"
	manifestKey string, // "" for root, or "stack" / "stack.sub"
	inputVars map[string]cty.Value,
	providerMap map[string]string, // child provRef -> root provRef
) (map[string]cty.Value, []string, error) {
	prevModDir := c.currentModDir
	prevProvMap := c.currentProviderMap
	c.currentModDir = modDir
	c.currentProviderMap = providerMap
	defer func() {
		c.currentModDir = prevModDir
		c.currentProviderMap = prevProvMap
	}()

	pm, err := c.parseModuleDir(modDir)
	if err != nil {
		return nil, nil, err
	}

	// 0. Parse `terraform { required_providers { ... } }` blocks (root takes precedence over child modules).
	c.parseRequiredProviders(pm.terraforms, modAddrPrefix == "")

	cwd, _ := os.Getwd()
	fns := hclStdFunctions(modDir)

	// 1. Evaluate `variable` blocks using inputVars + defaults + type constraints/optional() + validations.
	varMap := make(map[string]cty.Value, len(pm.variables))
	varBaseCtx := &hcl.EvalContext{Functions: fns}
	for _, vb := range pm.variables {
		vname := vb.Labels[0]
		vv, err := evalVariableBlock(vb, modAddrPrefix, inputVars, varBaseCtx)
		if err != nil {
			return nil, nil, err
		}
		varMap[vname] = vv
	}

	pathObj := cty.ObjectVal(map[string]cty.Value{
		"module": cty.StringVal(modDir),
		"root":   cty.StringVal(c.rootDir),
		"cwd":    cty.StringVal(cwd),
	})
	tfObj := cty.ObjectVal(map[string]cty.Value{
		"workspace": cty.StringVal("default"),
	})

	// Concrete pre-resolved `data.*` states injected during two-phase compilation.
	var resolvedDataCty cty.Value = cty.NilVal

	baseVars := func(locals map[string]cty.Value, modules map[string]cty.Value) map[string]cty.Value {
		m := map[string]cty.Value{
			"var":       cty.ObjectVal(varMap),
			"local":     cty.ObjectVal(locals),
			"path":      pathObj,
			"terraform": tfObj,
		}
		if len(modules) > 0 {
			m["module"] = cty.ObjectVal(modules)
		} else {
			m["module"] = cty.EmptyObjectVal
		}
		if resolvedDataCty != cty.NilVal {
			m["data"] = resolvedDataCty
		}
		return m
	}

	// Collect all local attribute expressions across all `locals {}` blocks.
	localExprs := make(map[string]hcl.Expression)
	for _, lb := range pm.locals {
		attrs, diags := lb.Body.JustAttributes()
		if diags.HasErrors() {
			return nil, nil, fmt.Errorf("module %q locals: %s", modAddrPrefix, diags.Error())
		}
		for k, a := range attrs {
			localExprs[k] = a.Expr
		}
	}

	// Pass 1 of `locals`: resolve all locals that only depend on var/path/local.
	resolvedLocals := make(map[string]cty.Value, len(localExprs))
	evalLocalsPass := func(modOutputs map[string]cty.Value, invs []*blockInventory) {
		for pass := 0; pass <= len(localExprs); pass++ {
			progress := false
			for k, expr := range localExprs {
				if _, done := resolvedLocals[k]; done {
					continue
				}
				ctx := &hcl.EvalContext{
					Variables: baseVars(resolvedLocals, modOutputs),
					Functions: fns,
				}
				if len(invs) > 0 {
					injectRefProxies(ctx, invs, []hcl.Expression{expr}, c.dataStates)
				}
				v, diags := expr.Value(ctx)
				if !diags.HasErrors() && !exprNeedsDeferredDueToTransform(expr, v, invs) {
					resolvedLocals[k] = v
					progress = true
				}
			}
			if !progress {
				break
			}
		}
	}
	evalLocalsPass(nil, nil)

	// 1b. Evaluate root `provider "<name>" { ... }` blocks (with optional `alias`).
	if modAddrPrefix == "" && len(pm.providers) > 0 {
		pctx := &hcl.EvalContext{
			Variables: baseVars(resolvedLocals, nil),
			Functions: fns,
		}
		if err := c.evalProviderBlocks(pm.providers, pctx); err != nil {
			return nil, nil, err
		}
	}

	// 2a. Expand `data` inventories FIRST so concrete `dataStates` can drive downstream
	//     `locals`, `count`, and `for_each` (two-phase data-backed expansion!).
	var inventories []*blockInventory
	var dataInventories []*blockInventory
	preCtx := &hcl.EvalContext{
		Variables: baseVars(resolvedLocals, nil),
		Functions: fns,
	}
	for _, db := range pm.datas {
		inv, err := c.expandBlockInventory("data", db.Labels[0], db.Labels[1], db, modAddrPrefix, preCtx, nil, localExprs)
		if err != nil {
			return nil, nil, err
		}
		inventories = append(inventories, inv)
		dataInventories = append(dataInventories, inv)
	}

	// Hydrate any pre-resolved `data.*` states into `resolvedDataCty` and re-evaluate locals.
	if len(c.dataStates) > 0 && len(dataInventories) > 0 {
		resolvedDataCty = buildConcreteDataCty(dataInventories, c.dataStates)
		evalLocalsPass(nil, nil)
		preCtx = &hcl.EvalContext{
			Variables: baseVars(resolvedLocals, nil),
			Functions: fns,
		}
	}

	// 2b. Expand `resource`, `ephemeral`, and `module` inventories (recording `needs_data` if a
	//     `count`/`for_each` depends on an unresolved `data.*` node).
	for _, rb := range pm.resources {
		inv, err := c.expandBlockInventory("resource", rb.Labels[0], rb.Labels[1], rb, modAddrPrefix, preCtx, dataInventories, localExprs)
		if err != nil {
			return nil, nil, err
		}
		inventories = append(inventories, inv)
	}
	for _, eb := range pm.ephemerals {
		inv, err := c.expandBlockInventory("ephemeral", eb.Labels[0], eb.Labels[1], eb, modAddrPrefix, preCtx, dataInventories, localExprs)
		if err != nil {
			return nil, nil, err
		}
		inventories = append(inventories, inv)
	}
	var modInventories []*blockInventory
	for _, mb := range pm.modules {
		inv, err := c.expandBlockInventory("module", "", mb.Labels[0], mb, modAddrPrefix, preCtx, dataInventories, localExprs)
		if err != nil {
			return nil, nil, err
		}
		modInventories = append(modInventories, inv)
	}

	// Pass 2 of `locals` (now that resource/data/ephemeral proxies exist).
	evalLocalsPass(nil, inventories)

	// 3. Compile child `module` blocks in dependency order (multi-pass so module B can use module A's outputs).
	moduleOutputs := make(map[string]cty.Value)
	moduleNodeIDs := make(map[string][]string)
	compiledMods := make(map[string]bool)
	var myNodeIDs []string

	for pass := 0; pass <= len(modInventories); pass++ {
		progress := false
		var lastErr error
		for _, minv := range modInventories {
			if compiledMods[minv.name] {
				continue
			}
			outVal, childIDs, err := c.compileChildModuleInventory(modDir, manifestKey, minv, resolvedLocals, moduleOutputs, inventories, baseVars, fns, providerMap)
			if err != nil {
				lastErr = err
				continue
			}
			moduleOutputs[minv.name] = outVal
			moduleNodeIDs[minv.name] = childIDs
			myNodeIDs = append(myNodeIDs, childIDs...)
			compiledMods[minv.name] = true
			progress = true
		}
		if len(compiledMods) == len(modInventories) {
			break
		}
		if !progress {
			return nil, nil, fmt.Errorf("module %q failed to compile child modules: %v", modAddrPrefix, lastErr)
		}
	}

	// Final `locals` pass now that all child `module.*` outputs are also populated.
	evalLocalsPass(moduleOutputs, inventories)
	if len(resolvedLocals) < len(localExprs) && len(c.needsData) == 0 {
		for k, expr := range localExprs {
			if _, ok := resolvedLocals[k]; !ok {
				// Allow locals that require deferred live-ref evaluation (they are inlined/deferred at use sites).
				if exprUsesLiveDeps(expr, inventories) || exprCallsProviderFunc(expr) {
					continue
				}
				ctx := &hcl.EvalContext{Variables: baseVars(resolvedLocals, moduleOutputs), Functions: fns}
				injectRefProxies(ctx, inventories, []hcl.Expression{expr}, c.dataStates)
				_, diags := expr.Value(ctx)
				return nil, nil, fmt.Errorf("module %q local.%s: %s", modAddrPrefix, k, diags.Error())
			}
		}
	}

	// 4. Evaluate all `resource`, `data`, and `ephemeral` instances into Graph IR nodes.
	for _, inv := range inventories {
		rawProvRef := extractBlockProviderRef(inv.block.Body)
		if rawProvRef == "" {
			rawProvRef = providerNameFromResourceType(inv.resType)
		}
		resolvedRef := resolveProviderRef(rawProvRef, providerMap)
		localProvName := providerLocalName(resolvedRef)
		c.usedProviders[resolvedRef] = localProvName
		nodeProviderKey := c.providerKeyForRef(resolvedRef)

		for _, inst := range inv.instances {
			instCtx := &hcl.EvalContext{
				Variables: baseVars(resolvedLocals, moduleOutputs),
				Functions: fns,
			}
			if inv.mode == instCount {
				instCtx.Variables["count"] = cty.ObjectVal(map[string]cty.Value{
					"index": cty.NumberIntVal(int64(inst.indexInt)),
				})
			} else if inv.mode == instForEach {
				instCtx.Variables["each"] = cty.ObjectVal(map[string]cty.Value{
					"key":   cty.StringVal(inst.indexKey),
					"value": inst.eachVal,
				})
			}

			allExprs := collectBodyExpressions(inv.block.Body)
			injectRefProxies(instCtx, inventories, allExprs, c.dataStates)

			cfgMap, deps, err := c.evalResourceBody(inv.block.Body, instCtx, inventories, moduleNodeIDs, inst.fullAddr, true)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", inst.fullAddr, err)
			}

			var lc *irLifecycle
			if inv.kind == "resource" || inv.kind == "data" {
				lc, err = c.parseResourceLifecycle(inv.block.Body, instCtx, modAddrPrefix, inst.fullAddr, inventories)
				if err != nil {
					return nil, nil, fmt.Errorf("%s: %w", inst.fullAddr, err)
				}
				if lc != nil && len(lc.ReplaceTriggeredBy) > 0 {
					depSet := make(map[string]bool, len(deps))
					for _, d := range deps {
						depSet[d] = true
					}
					for _, trig := range lc.ReplaceTriggeredBy {
						if !depSet[trig] {
							deps = append(deps, trig)
							depSet[trig] = true
						}
					}
					sort.Strings(deps)
				}
			}

			nodeRegion := c.region
			if cp, ok := c.configuredProviders[resolvedRef]; ok && cp != nil {
				if pr, ok := cp.Config["region"].(string); ok && pr != "" {
					nodeRegion = pr
				}
			}
			if rVal, ok := cfgMap["region"].(string); ok && rVal != "" {
				nodeRegion = rVal
			}

			kind := inv.kind
			if kind == "" {
				kind = "resource"
			}
			node := irNode{
				ID:          inst.fullAddr,
				Kind:        kind,
				AccountID:   c.accountID,
				Region:      nodeRegion,
				ProviderKey: nodeProviderKey,
				Type:        inv.resType,
				Config:      cfgMap,
				DependsOn:   deps,
				Lifecycle:   lc,
			}
			c.nodes = append(c.nodes, node)
			myNodeIDs = append(myNodeIDs, inst.fullAddr)
		}
	}

	// 4b. Parse `moved`, `import`, `removed`, and `check` blocks in this module.
	modCtx := &hcl.EvalContext{
		Variables: baseVars(resolvedLocals, moduleOutputs),
		Functions: fns,
	}
	if err := c.parseRefactoringAndChecks(pm, modAddrPrefix, modCtx, inventories, providerMap); err != nil {
		return nil, nil, fmt.Errorf("module %q: %w", modAddrPrefix, err)
	}

	// 5. Evaluate module `output` blocks so parent modules can reference `module.<name>.<out>`,
	//    and emit root module outputs into Graph IR `outputs` for `substate output`.
	outMap := make(map[string]cty.Value, len(pm.outputs))
	for _, ob := range pm.outputs {
		oname := ob.Labels[0]
		outSchema := &hcl.BodySchema{
			Attributes: []hcl.AttributeSchema{
				{Name: "value"},
				{Name: "description"},
				{Name: "sensitive"},
				{Name: "ephemeral"},
				{Name: "depends_on"},
			},
			Blocks: []hcl.BlockHeaderSchema{
				{Type: "precondition"},
			},
		}
		oc, _, diags := ob.Body.PartialContent(outSchema)
		if diags.HasErrors() {
			return nil, nil, fmt.Errorf("module %q output %q: %s", modAddrPrefix, oname, diags.Error())
		}
		valAttr, ok := oc.Attributes["value"]
		if !ok {
			continue
		}
		octx := &hcl.EvalContext{
			Variables: baseVars(resolvedLocals, moduleOutputs),
			Functions: fns,
		}
		injectRefProxies(octx, inventories, []hcl.Expression{valAttr.Expr}, c.dataStates)
		if modAddrPrefix == "" {
			irVal, err := c.evalAttrExpr("output."+oname, valAttr.Expr, octx, inventories, "")
			if err != nil {
				if len(c.needsData) > 0 {
					continue
				}
				return nil, nil, fmt.Errorf("output %q: %w", oname, err)
			}
			isSens := false
			if sa, hasSens := oc.Attributes["sensitive"]; hasSens {
				if sv, sd := sa.Expr.Value(octx); !sd.HasErrors() && sv.Type() == cty.Bool && !sv.IsNull() {
					isSens = sv.True()
				}
			}
			desc := ""
			if da, hasDesc := oc.Attributes["description"]; hasDesc {
				if dv, dd := da.Expr.Value(octx); !dd.HasErrors() && dv.Type() == cty.String && !dv.IsNull() {
					desc = dv.AsString()
				}
			}
			c.outputs = append(c.outputs, irOutput{
				Name:        oname,
				Value:       irVal,
				Sensitive:   isSens,
				Description: desc,
			})
		}
		ov, diags := valAttr.Expr.Value(octx)
		if diags.HasErrors() {
			if len(c.needsData) > 0 || modAddrPrefix == "" {
				continue
			}
			return nil, nil, fmt.Errorf("module %q output %q: %s", modAddrPrefix, oname, diags.Error())
		}
		outMap[oname] = ov
	}

	return outMap, myNodeIDs, nil
}

func (c *hclCompiler) compileChildModuleInventory(
	parentDir string,
	parentManifestKey string,
	minv *blockInventory,
	resolvedLocals map[string]cty.Value,
	moduleOutputs map[string]cty.Value,
	inventories []*blockInventory,
	baseVars func(map[string]cty.Value, map[string]cty.Value) map[string]cty.Value,
	fns map[string]function.Function,
	parentProviderMap map[string]string,
) (cty.Value, []string, error) {
	attrs, diags := minv.block.Body.JustAttributes()
	if diags.HasErrors() {
		return cty.NilVal, nil, fmt.Errorf("module %q attributes: %s", minv.name, diags.Error())
	}
	srcAttr, ok := attrs["source"]
	if !ok {
		return cty.NilVal, nil, fmt.Errorf("module %q missing required attribute 'source'", minv.name)
	}
	srcVal, diags := srcAttr.Expr.Value(&hcl.EvalContext{Functions: fns})
	if diags.HasErrors() || srcVal.Type() != cty.String {
		return cty.NilVal, nil, fmt.Errorf("module %q source must be a constant string", minv.name)
	}
	source := srcVal.AsString()

	version := ""
	if verAttr, ok := attrs["version"]; ok {
		if vv, vd := verAttr.Expr.Value(&hcl.EvalContext{Functions: fns}); !vd.HasErrors() && vv.Type() == cty.String && !vv.IsNull() {
			version = vv.AsString()
		}
	}

	childManifestKey := minv.name
	if parentManifestKey != "" {
		childManifestKey = parentManifestKey + "." + minv.name
	}
	childDir, err := c.resolveOrFetchModuleDir(parentDir, childManifestKey, source, version)
	if err != nil {
		return cty.NilVal, nil, fmt.Errorf("module %q: %w", minv.name, err)
	}

	childProviderMap := parseModuleProvidersMap(attrs["providers"], parentProviderMap)

	allExprs := make([]hcl.Expression, 0, len(attrs))
	for k, a := range attrs {
		if k == "source" || k == "version" || k == "count" || k == "for_each" || k == "depends_on" || k == "providers" {
			continue
		}
		allExprs = append(allExprs, a.Expr)
	}

	var allChildIDs []string
	switch minv.mode {
	case instSingle:
		if len(minv.instances) == 0 {
			return cty.EmptyObjectVal, nil, nil
		}
		inst := minv.instances[0]
		mctx := &hcl.EvalContext{Variables: baseVars(resolvedLocals, moduleOutputs), Functions: fns}
		injectRefProxies(mctx, inventories, allExprs, c.dataStates)
		childVars, err := evalModuleInputs(attrs, mctx)
		if err != nil {
			return cty.NilVal, nil, err
		}
		outs, ids, err := c.compileModule(childDir, inst.fullAddr, childManifestKey, childVars, childProviderMap)
		if err != nil {
			return cty.NilVal, nil, err
		}
		return cty.ObjectVal(outs), ids, nil

	case instCount:
		tup := make([]cty.Value, len(minv.instances))
		for i, inst := range minv.instances {
			mctx := &hcl.EvalContext{Variables: baseVars(resolvedLocals, moduleOutputs), Functions: fns}
			mctx.Variables["count"] = cty.ObjectVal(map[string]cty.Value{
				"index": cty.NumberIntVal(int64(inst.indexInt)),
			})
			injectRefProxies(mctx, inventories, allExprs, c.dataStates)
			childVars, err := evalModuleInputs(attrs, mctx)
			if err != nil {
				return cty.NilVal, nil, err
			}
			outs, ids, err := c.compileModule(childDir, inst.fullAddr, childManifestKey, childVars, childProviderMap)
			if err != nil {
				return cty.NilVal, nil, err
			}
			tup[i] = cty.ObjectVal(outs)
			allChildIDs = append(allChildIDs, ids...)
		}
		return cty.TupleVal(tup), allChildIDs, nil

	case instForEach:
		obj := make(map[string]cty.Value, len(minv.instances))
		for _, inst := range minv.instances {
			mctx := &hcl.EvalContext{Variables: baseVars(resolvedLocals, moduleOutputs), Functions: fns}
			mctx.Variables["each"] = cty.ObjectVal(map[string]cty.Value{
				"key":   cty.StringVal(inst.indexKey),
				"value": inst.eachVal,
			})
			injectRefProxies(mctx, inventories, allExprs, c.dataStates)
			childVars, err := evalModuleInputs(attrs, mctx)
			if err != nil {
				return cty.NilVal, nil, err
			}
			outs, ids, err := c.compileModule(childDir, inst.fullAddr, childManifestKey, childVars, childProviderMap)
			if err != nil {
				return cty.NilVal, nil, err
			}
			obj[inst.indexKey] = cty.ObjectVal(outs)
			allChildIDs = append(allChildIDs, ids...)
		}
		return cty.ObjectVal(obj), allChildIDs, nil
	}
	return cty.EmptyObjectVal, nil, nil
}

func (c *hclCompiler) providerKeyForRef(provRef string) string {
	if c.explicitProviderKey != "" {
		if provRef == "aws" || strings.HasPrefix(c.explicitProviderKey, provRef+":") {
			return c.explicitProviderKey
		}
	}
	return provRef + ":" + c.accountID
}

func providerLocalName(provRef string) string {
	if dot := strings.IndexByte(provRef, '.'); dot > 0 {
		return provRef[:dot]
	}
	return provRef
}

func providerNameFromResourceType(resType string) string {
	if u := strings.IndexByte(resType, '_'); u > 0 {
		return resType[:u]
	}
	return resType
}

func normalizeProviderSource(raw, fallbackLocal string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "hashicorp/" + fallbackLocal
	}
	s = strings.TrimPrefix(s, "registry.opentofu.org/")
	s = strings.TrimPrefix(s, "registry.terraform.io/")
	if !strings.Contains(s, "/") {
		return "hashicorp/" + s
	}
	return s
}

func (c *hclCompiler) parseRequiredProviders(tfBlocks []*hcl.Block, isRoot bool) {
	reqSchema := &hcl.BodySchema{
		Blocks: []hcl.BlockHeaderSchema{
			{Type: "required_providers"},
		},
	}
	for _, tb := range tfBlocks {
		content, _, _ := tb.Body.PartialContent(reqSchema)
		if content == nil {
			continue
		}
		for _, rpb := range content.Blocks {
			attrs, _ := rpb.Body.JustAttributes()
			for localName, attr := range attrs {
				val, diags := attr.Expr.Value(nil)
				if diags.HasErrors() || val.IsNull() || !val.IsKnown() {
					continue
				}
				var spec requiredProviderSpec
				if val.Type() == cty.String {
					spec.Source = "hashicorp/" + localName
					spec.Version = val.AsString()
				} else if val.Type().IsObjectType() || val.Type().IsMapType() {
					if val.Type().HasAttribute("source") || val.Type().IsMapType() {
						if sv := safeGetAttr(val, "source"); sv.Type() == cty.String && !sv.IsNull() {
							spec.Source = normalizeProviderSource(sv.AsString(), localName)
						}
					}
					if vv := safeGetAttr(val, "version"); vv.Type() == cty.String && !vv.IsNull() {
						spec.Version = strings.TrimSpace(vv.AsString())
					}
				}
				if spec.Source == "" {
					spec.Source = "hashicorp/" + localName
				}
				existing, exists := c.requiredProviders[localName]
				if isRoot || !exists {
					c.requiredProviders[localName] = spec
				} else {
					if existing.Source == "" {
						existing.Source = spec.Source
					}
					if existing.Version == "" {
						existing.Version = spec.Version
					}
					c.requiredProviders[localName] = existing
				}
			}
		}
	}
}

func safeGetAttr(val cty.Value, key string) cty.Value {
	if val == cty.NilVal || val.IsNull() || !val.IsKnown() {
		return cty.NullVal(cty.DynamicPseudoType)
	}
	if val.Type().IsObjectType() {
		if val.Type().HasAttribute(key) {
			return val.GetAttr(key)
		}
		return cty.NullVal(cty.DynamicPseudoType)
	}
	if val.Type().IsMapType() {
		m := val.AsValueMap()
		if v, ok := m[key]; ok {
			return v
		}
	}
	return cty.NullVal(cty.DynamicPseudoType)
}

func (c *hclCompiler) evalProviderBlocks(provBlocks []*hcl.Block, ctx *hcl.EvalContext) error {
	for _, pb := range provBlocks {
		if len(pb.Labels) == 0 {
			continue
		}
		localName := pb.Labels[0]
		cfgMap, _, err := c.evalResourceBody(pb.Body, ctx, nil, nil, "", false)
		if err != nil {
			return fmt.Errorf("provider %q: %w", localName, err)
		}
		alias := ""
		if aVal, ok := cfgMap["alias"].(string); ok && aVal != "" {
			alias = aVal
			delete(cfgMap, "alias")
		}
		ref := localName
		if alias != "" {
			ref = localName + "." + alias
		}
		c.configuredProviders[ref] = &configuredProviderSpec{
			LocalName: localName,
			Alias:     alias,
			Config:    cfgMap,
		}
	}
	return nil
}

func traversalToProviderRef(expr hcl.Expression) string {
	if okc, ok := expr.(*hclsyntax.ObjectConsKeyExpr); ok {
		expr = okc.Wrapped
	}
	travs := expr.Variables()
	if len(travs) == 0 {
		if v, diags := expr.Value(nil); !diags.HasErrors() && v.Type() == cty.String && !v.IsNull() {
			return strings.TrimSpace(v.AsString())
		}
		return ""
	}
	t := travs[0]
	if len(t) == 0 {
		return ""
	}
	root, ok := t[0].(hcl.TraverseRoot)
	if !ok {
		return ""
	}
	if len(t) >= 2 {
		if attr, ok := t[1].(hcl.TraverseAttr); ok {
			return root.Name + "." + attr.Name
		}
	}
	return root.Name
}

func extractBlockProviderRef(body hcl.Body) string {
	if sb, ok := body.(*hclsyntax.Body); ok {
		if attr, exists := sb.Attributes["provider"]; exists {
			return traversalToProviderRef(attr.Expr)
		}
		return ""
	}
	if attrs, _ := body.JustAttributes(); attrs != nil {
		if attr, exists := attrs["provider"]; exists {
			return traversalToProviderRef(attr.Expr)
		}
	}
	return ""
}

func parseModuleProvidersMap(attr *hcl.Attribute, parentMap map[string]string) map[string]string {
	out := make(map[string]string, len(parentMap))
	for k, v := range parentMap {
		out[k] = v
	}
	if attr == nil {
		return out
	}
	objExpr, ok := attr.Expr.(*hclsyntax.ObjectConsExpr)
	if !ok {
		return out
	}
	for _, item := range objExpr.Items {
		childRef := traversalToProviderRef(item.KeyExpr)
		if childRef == "" {
			if kv, diags := item.KeyExpr.Value(nil); !diags.HasErrors() && kv.Type() == cty.String && !kv.IsNull() {
				childRef = strings.TrimSpace(kv.AsString())
			}
		}
		parentRef := traversalToProviderRef(item.ValueExpr)
		if childRef != "" && parentRef != "" {
			out[childRef] = resolveProviderRef(parentRef, parentMap)
		}
	}
	return out
}

func resolveProviderRef(ref string, providerMap map[string]string) string {
	if len(providerMap) == 0 {
		return ref
	}
	if mapped, ok := providerMap[ref]; ok && mapped != "" {
		return mapped
	}
	local := providerLocalName(ref)
	if mapped, ok := providerMap[local]; ok && mapped != "" {
		return mapped
	}
	return ref
}

func evalModuleInputs(attrs hcl.Attributes, ctx *hcl.EvalContext) (map[string]cty.Value, error) {
	out := make(map[string]cty.Value, len(attrs))
	for k, a := range attrs {
		if k == "source" || k == "version" || k == "count" || k == "for_each" || k == "depends_on" || k == "providers" {
			continue
		}
		v, diags := a.Expr.Value(ctx)
		if diags.HasErrors() {
			return nil, fmt.Errorf("module input %q: %s", k, diags.Error())
		}
		out[k] = v
	}
	return out, nil
}

// buildConcreteDataCty constructs a `data.<type>.<name>` cty.Value object from pre-resolved
// `dataStates` so `locals`, `count`, and `for_each` can expand dynamically from live/cached data sources.
func buildConcreteDataCty(dataInvs []*blockInventory, dataStates map[string]any) cty.Value {
	byType := make(map[string]map[string]cty.Value)
	for _, inv := range dataInvs {
		switch inv.mode {
		case instSingle:
			if len(inv.instances) == 0 {
				continue
			}
			raw, ok := dataStates[inv.instances[0].fullAddr]
			if !ok {
				continue
			}
			cv, err := jsonToCtyDynamicWithUnknown(raw)
			if err != nil {
				continue
			}
			if byType[inv.resType] == nil {
				byType[inv.resType] = make(map[string]cty.Value)
			}
			byType[inv.resType][inv.name] = cv
		case instCount:
			allFound := len(inv.instances) > 0
			elems := make([]cty.Value, len(inv.instances))
			for i, inst := range inv.instances {
				raw, ok := dataStates[inst.fullAddr]
				if !ok {
					allFound = false
					break
				}
				cv, err := jsonToCtyDynamicWithUnknown(raw)
				if err != nil {
					allFound = false
					break
				}
				elems[i] = cv
			}
			if allFound {
				if byType[inv.resType] == nil {
					byType[inv.resType] = make(map[string]cty.Value)
				}
				byType[inv.resType][inv.name] = cty.TupleVal(elems)
			}
		case instForEach:
			allFound := len(inv.instances) > 0
			m := make(map[string]cty.Value, len(inv.instances))
			for _, inst := range inv.instances {
				raw, ok := dataStates[inst.fullAddr]
				if !ok {
					allFound = false
					break
				}
				cv, err := jsonToCtyDynamicWithUnknown(raw)
				if err != nil {
					allFound = false
					break
				}
				m[inst.indexKey] = cv
			}
			if allFound {
				if byType[inv.resType] == nil {
					byType[inv.resType] = make(map[string]cty.Value)
				}
				byType[inv.resType][inv.name] = cty.ObjectVal(m)
			}
		}
	}
	if len(byType) == 0 {
		return cty.NilVal
	}
	dmap := make(map[string]cty.Value, len(byType))
	for dt, names := range byType {
		dmap[dt] = cty.ObjectVal(names)
	}
	return cty.ObjectVal(dmap)
}

// collectMissingDataRefs inspects `expr` (and transitively any referenced `local.*` expressions)
// for `data.<type>.<name>` references whose instances are not yet in `c.dataStates`.
func (c *hclCompiler) collectMissingDataRefs(
	expr hcl.Expression,
	dataInvs []*blockInventory,
	localExprs map[string]hcl.Expression,
	visitedLocals map[string]bool,
) []string {
	if len(dataInvs) == 0 {
		return nil
	}
	var missing []string
	for _, trav := range expr.Variables() {
		if len(trav) < 2 {
			continue
		}
		root, ok := trav[0].(hcl.TraverseRoot)
		if !ok {
			continue
		}
		if root.Name == "local" {
			if la, ok := trav[1].(hcl.TraverseAttr); ok && !visitedLocals[la.Name] {
				visitedLocals[la.Name] = true
				if lexpr, exists := localExprs[la.Name]; exists {
					missing = append(missing, c.collectMissingDataRefs(lexpr, dataInvs, localExprs, visitedLocals)...)
				}
			}
			continue
		}
		if root.Name == "data" && len(trav) >= 3 {
			ta, ok1 := trav[1].(hcl.TraverseAttr)
			na, ok2 := trav[2].(hcl.TraverseAttr)
			if !ok1 || !ok2 {
				continue
			}
			for _, dinv := range dataInvs {
				if dinv.resType == ta.Name && dinv.name == na.Name {
					for _, inst := range dinv.instances {
						if _, ok := c.dataStates[inst.fullAddr]; !ok {
							missing = append(missing, inst.fullAddr)
						}
					}
				}
			}
		}
	}
	return missing
}

func (c *hclCompiler) expandBlockInventory(
	kind, resType, name string,
	blk *hcl.Block,
	modAddrPrefix string,
	ctx *hcl.EvalContext,
	dataInvs []*blockInventory,
	localExprs map[string]hcl.Expression,
) (*blockInventory, error) {
	inv := &blockInventory{
		kind:    kind,
		resType: resType,
		name:    name,
		block:   blk,
		mode:    instSingle,
	}

	var shortBase string
	switch kind {
	case "resource":
		shortBase = resType + "." + name
	case "data":
		shortBase = "data." + resType + "." + name
	case "ephemeral":
		shortBase = "ephemeral." + resType + "." + name
	case "module":
		shortBase = "module." + name
	}
	fullBase := shortBase
	if modAddrPrefix != "" {
		fullBase = modAddrPrefix + "." + shortBase
	}

	metaSchema := &hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{
			{Name: "count"},
			{Name: "for_each"},
		},
	}
	meta, _, _ := blk.Body.PartialContent(metaSchema)

	if feAttr, ok := meta.Attributes["for_each"]; ok {
		inv.mode = instForEach
		val, diags := feAttr.Expr.Value(ctx)
		if diags.HasErrors() {
			missing := c.collectMissingDataRefs(feAttr.Expr, dataInvs, localExprs, map[string]bool{})
			if len(missing) > 0 {
				for _, id := range missing {
					c.needsData[id] = true
				}
				return inv, nil
			}
			return nil, fmt.Errorf("%s for_each: %s", fullBase, diags.Error())
		}
		val, _ = val.UnmarkDeep()
		if val.IsNull() || !val.IsKnown() {
			return inv, nil
		}
		var keys []string
		keyVals := make(map[string]cty.Value)
		switch {
		case val.Type().IsMapType() || val.Type().IsObjectType():
			it := val.ElementIterator()
			for it.Next() {
				k, v := it.Element()
				ks := k.AsString()
				keys = append(keys, ks)
				keyVals[ks] = v
			}
		case val.Type().IsSetType() || val.Type().IsListType() || val.Type().IsTupleType():
			it := val.ElementIterator()
			for it.Next() {
				_, v := it.Element()
				ks := v.AsString()
				keys = append(keys, ks)
				keyVals[ks] = v
			}
		default:
			return nil, fmt.Errorf("%s for_each requires a map, object, or set of strings, got %s", fullBase, val.Type().FriendlyName())
		}
		sort.Strings(keys)
		for _, k := range keys {
			suffix := fmt.Sprintf("[%q]", k)
			inv.instances = append(inv.instances, expandedInstance{
				indexKey:  k,
				eachVal:   keyVals[k],
				fullAddr:  fullBase + suffix,
				shortAddr: shortBase + suffix,
			})
		}
		return inv, nil
	}

	if cntAttr, ok := meta.Attributes["count"]; ok {
		inv.mode = instCount
		val, diags := cntAttr.Expr.Value(ctx)
		if diags.HasErrors() {
			missing := c.collectMissingDataRefs(cntAttr.Expr, dataInvs, localExprs, map[string]bool{})
			if len(missing) > 0 {
				for _, id := range missing {
					c.needsData[id] = true
				}
				return inv, nil
			}
			return nil, fmt.Errorf("%s count: %s", fullBase, diags.Error())
		}
		val, _ = val.UnmarkDeep()
		if val.IsNull() || !val.IsKnown() {
			return inv, nil
		}
		n, _ := val.AsBigFloat().Int64()
		for i := 0; i < int(n); i++ {
			suffix := fmt.Sprintf("[%d]", i)
			inv.instances = append(inv.instances, expandedInstance{
				indexInt:  i,
				fullAddr:  fullBase + suffix,
				shortAddr: shortBase + suffix,
			})
		}
		return inv, nil
	}

	inv.instances = []expandedInstance{{
		fullAddr:  fullBase,
		shortAddr: shortBase,
	}}
	return inv, nil
}

// collectBodyExpressions gathers all HCL expressions inside a resource/data body
// (including nested blocks and dynamic blocks) so we can pre-populate `$ref` proxies.
func collectBodyExpressions(body hcl.Body) []hcl.Expression {
	var exprs []hcl.Expression
	sb, ok := body.(*hclsyntax.Body)
	if !ok {
		if attrs, diags := body.JustAttributes(); !diags.HasErrors() {
			for _, a := range attrs {
				exprs = append(exprs, a.Expr)
			}
		}
		return exprs
	}
	for _, a := range sb.Attributes {
		exprs = append(exprs, a.Expr)
	}
	for _, blk := range sb.Blocks {
		if blk.Type == "lifecycle" || blk.Type == "provisioner" || blk.Type == "connection" {
			continue
		}
		exprs = append(exprs, collectBodyExpressions(blk.Body)...)
	}
	return exprs
}

// refPathNode builds a nested cty object/tuple tree for attribute paths referenced on a resource/data proxy.
type refPathNode struct {
	children map[string]*refPathNode
	indices  map[int]*refPathNode
	leafPath string // non-empty if this node itself is a leaf attribute path
}

func (n *refPathNode) add(steps []hcl.Traverser, fullPath string) {
	if len(steps) == 0 {
		n.leafPath = fullPath
		return
	}
	switch s := steps[0].(type) {
	case hcl.TraverseAttr:
		if n.children == nil {
			n.children = make(map[string]*refPathNode)
		}
		child, ok := n.children[s.Name]
		if !ok {
			child = &refPathNode{}
			n.children[s.Name] = child
		}
		child.add(steps[1:], fullPath)
	case hcl.TraverseIndex:
		if s.Key.Type() == cty.Number {
			idx, _ := s.Key.AsBigFloat().Int64()
			if n.indices == nil {
				n.indices = make(map[int]*refPathNode)
			}
			child, ok := n.indices[int(idx)]
			if !ok {
				child = &refPathNode{}
				n.indices[int(idx)] = child
			}
			child.add(steps[1:], fullPath)
		} else if s.Key.Type() == cty.String {
			if n.children == nil {
				n.children = make(map[string]*refPathNode)
			}
			child, ok := n.children[s.Key.AsString()]
			if !ok {
				child = &refPathNode{}
				n.children[s.Key.AsString()] = child
			}
			child.add(steps[1:], fullPath)
		}
	}
}

func (n *refPathNode) toCty(nodeID string) cty.Value {
	if len(n.children) == 0 && len(n.indices) == 0 {
		return makeRefVal(nodeID, n.leafPath)
	}
	if len(n.indices) > 0 && len(n.children) == 0 {
		maxIdx := 0
		for idx := range n.indices {
			if idx > maxIdx {
				maxIdx = idx
			}
		}
		elems := make([]cty.Value, maxIdx+1)
		for i := range elems {
			if child, ok := n.indices[i]; ok {
				elems[i] = child.toCty(nodeID)
			} else {
				elems[i] = cty.NullVal(cty.DynamicPseudoType)
			}
		}
		return cty.TupleVal(elems)
	}
	obj := make(map[string]cty.Value, len(n.children))
	for k, child := range n.children {
		obj[k] = child.toCty(nodeID)
	}
	return cty.ObjectVal(obj)
}

func formatAttrPath(steps []hcl.Traverser) string {
	var b strings.Builder
	for i, s := range steps {
		switch t := s.(type) {
		case hcl.TraverseAttr:
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(t.Name)
		case hcl.TraverseIndex:
			if t.Key.Type() == cty.Number {
				iv, _ := t.Key.AsBigFloat().Int64()
				fmt.Fprintf(&b, "[%d]", iv)
			} else if t.Key.Type() == cty.String {
				fmt.Fprintf(&b, "[%q]", t.Key.AsString())
			}
		}
	}
	return b.String()
}

// injectRefProxies inspects all HCL traversals and relative attribute accesses across `exprs`
// and populates lazy `$ref` proxy objects in `ctx.Variables` for every referenced resource,
// data source, or ephemeral resource (preserving concrete `dataStates` where supplied).
func injectRefProxies(ctx *hcl.EvalContext, invs []*blockInventory, exprs []hcl.Expression, dataStates map[string]any) {
	if len(invs) == 0 || len(exprs) == 0 {
		return
	}
	// Index inventories by (kind, resType, name).
	resIndex := make(map[string]map[string]*blockInventory)
	dataIndex := make(map[string]map[string]*blockInventory)
	ephIndex := make(map[string]map[string]*blockInventory)
	for _, inv := range invs {
		switch inv.kind {
		case "resource":
			if resIndex[inv.resType] == nil {
				resIndex[inv.resType] = make(map[string]*blockInventory)
			}
			resIndex[inv.resType][inv.name] = inv
		case "data":
			if dataIndex[inv.resType] == nil {
				dataIndex[inv.resType] = make(map[string]*blockInventory)
			}
			dataIndex[inv.resType][inv.name] = inv
		case "ephemeral":
			if ephIndex[inv.resType] == nil {
				ephIndex[inv.resType] = make(map[string]*blockInventory)
			}
			ephIndex[inv.resType][inv.name] = inv
		}
	}

	// Track which attribute paths are requested for each blockInventory.
	requested := make(map[*blockInventory]*refPathNode)
	ensureNode := func(inv *blockInventory) *refPathNode {
		n, ok := requested[inv]
		if !ok {
			n = &refPathNode{}
			requested[inv] = n
		}
		return n
	}

	addTraversal := func(trav hcl.Traversal) {
		if len(trav) < 2 {
			return
		}
		root, ok := trav[0].(hcl.TraverseRoot)
		if !ok {
			return
		}
		var inv *blockInventory
		var rest []hcl.Traverser
		if root.Name == "data" || root.Name == "ephemeral" {
			if len(trav) < 3 {
				return
			}
			tAttr, ok1 := trav[1].(hcl.TraverseAttr)
			nAttr, ok2 := trav[2].(hcl.TraverseAttr)
			if !ok1 || !ok2 {
				return
			}
			if root.Name == "data" {
				inv = dataIndex[tAttr.Name][nAttr.Name]
			} else {
				inv = ephIndex[tAttr.Name][nAttr.Name]
			}
			rest = trav[3:]
		} else {
			nAttr, ok2 := trav[1].(hcl.TraverseAttr)
			if !ok2 {
				return
			}
			inv = resIndex[root.Name][nAttr.Name]
			rest = trav[2:]
		}
		if inv == nil {
			return
		}
		node := ensureNode(inv)
		// Strip leading instance index (count/for_each) if present.
		if inv.mode != instSingle && len(rest) > 0 {
			if _, isIdx := rest[0].(hcl.TraverseIndex); isIdx {
				rest = rest[1:]
			}
		}
		if len(rest) > 0 {
			node.add(rest, formatAttrPath(rest))
		} else {
			// Ensure at least `id` and `arn` exist if referenced as a whole object (e.g. for loop / dynamic index).
			node.add([]hcl.Traverser{hcl.TraverseAttr{Name: "id"}}, "id")
			node.add([]hcl.Traverser{hcl.TraverseAttr{Name: "arn"}}, "arn")
		}
	}

	for _, expr := range exprs {
		for _, trav := range expr.Variables() {
			addTraversal(trav)
		}
		if synExpr, ok := expr.(hclsyntax.Expression); ok {
			_ = hclsyntax.VisitAll(synExpr, func(node hclsyntax.Node) hcl.Diagnostics {
				switch n := node.(type) {
				case *hclsyntax.RelativeTraversalExpr:
					for _, sv := range n.Source.Variables() {
						if len(sv) >= 2 {
							combined := make(hcl.Traversal, 0, len(sv)+len(n.Traversal))
							combined = append(combined, sv...)
							combined = append(combined, n.Traversal...)
							addTraversal(combined)
						}
					}
				case *hclsyntax.SplatExpr:
					if rel, ok := n.Each.(*hclsyntax.RelativeTraversalExpr); ok {
						for _, sv := range n.Source.Variables() {
							if len(sv) >= 2 {
								combined := make(hcl.Traversal, 0, len(sv)+len(rel.Traversal))
								combined = append(combined, sv...)
								combined = append(combined, rel.Traversal...)
								addTraversal(combined)
							}
						}
					}
				case *hclsyntax.ForExpr:
					if n.ValVar != "" {
						collVars := n.CollExpr.Variables()
						valExprs := []hclsyntax.Expression{n.ValExpr}
						if n.KeyExpr != nil {
							valExprs = append(valExprs, n.KeyExpr)
						}
						if n.CondExpr != nil {
							valExprs = append(valExprs, n.CondExpr)
						}
						for _, ve := range valExprs {
							for _, tv := range ve.Variables() {
								if len(tv) >= 2 {
									if root, ok := tv[0].(hcl.TraverseRoot); ok && root.Name == n.ValVar {
										for _, cv := range collVars {
											if len(cv) >= 2 {
												combined := make(hcl.Traversal, 0, len(cv)+len(tv)-1)
												combined = append(combined, cv...)
												combined = append(combined, tv[1:]...)
												addTraversal(combined)
											}
										}
									}
								}
							}
						}
					}
				}
				return nil
			})
		}
	}

	if len(requested) == 0 {
		return
	}

	// Build cty objects for referenced resource types, `data`, and `ephemeral`.
	resByType := make(map[string]map[string]cty.Value)
	dataByType := make(map[string]map[string]cty.Value)
	ephByType := make(map[string]map[string]cty.Value)

	for inv, tree := range requested {
		var val cty.Value
		switch inv.mode {
		case instSingle:
			if len(inv.instances) == 0 {
				val = cty.NullVal(cty.DynamicPseudoType)
			} else {
				val = tree.toCty(inv.instances[0].fullAddr)
			}
		case instCount:
			elems := make([]cty.Value, len(inv.instances))
			for i, inst := range inv.instances {
				elems[i] = tree.toCty(inst.fullAddr)
			}
			val = cty.TupleVal(elems)
		case instForEach:
			m := make(map[string]cty.Value, len(inv.instances))
			for _, inst := range inv.instances {
				m[inst.indexKey] = tree.toCty(inst.fullAddr)
			}
			val = cty.ObjectVal(m)
		}

		switch inv.kind {
		case "resource":
			if resByType[inv.resType] == nil {
				resByType[inv.resType] = make(map[string]cty.Value)
			}
			resByType[inv.resType][inv.name] = val
		case "data":
			if dataByType[inv.resType] == nil {
				dataByType[inv.resType] = make(map[string]cty.Value)
			}
			dataByType[inv.resType][inv.name] = val
		case "ephemeral":
			if ephByType[inv.resType] == nil {
				ephByType[inv.resType] = make(map[string]cty.Value)
			}
			ephByType[inv.resType][inv.name] = val
		}
	}

	for rtype, names := range resByType {
		ctx.Variables[rtype] = cty.ObjectVal(names)
	}
	if len(dataByType) > 0 {
		dmap := make(map[string]cty.Value, len(dataByType))
		for dtype, names := range dataByType {
			dmap[dtype] = cty.ObjectVal(names)
		}
		ctx.Variables["data"] = cty.ObjectVal(dmap)
	}
	if len(ephByType) > 0 {
		emap := make(map[string]cty.Value, len(ephByType))
		for etype, names := range ephByType {
			emap[etype] = cty.ObjectVal(names)
		}
		ctx.Variables["ephemeral"] = cty.ObjectVal(emap)
	}
}

func (c *hclCompiler) evalAttrExpr(
	attrName string,
	expr hcl.Expression,
	ctx *hcl.EvalContext,
	invs []*blockInventory,
	selfNodeID string,
) (any, error) {
	// Always defer `provider::*` calls so `hcl.eval` executes them against the live provider pool.
	if exprCallsProviderFunc(expr) {
		return c.buildDeferredExpr(expr, ctx, invs, selfNodeID)
	}

	v, diags := expr.Value(ctx)
	if diags.HasErrors() {
		if exprUsesLiveDeps(expr, invs) {
			return c.buildDeferredExpr(expr, ctx, invs, selfNodeID)
		}
		return nil, fmt.Errorf("attribute %q: %s", attrName, diags.Error())
	}

	// If the expression transformed live refs (e.g. `upper(res.attr)`, `for x in res.list : ...`,
	// `merge(res.tags, ...)`, `res[*].id`, `cidrsubnet(res.cidr, ...)`, `cond ? a : b`),
	// emit a deferred `$hcl_expr` so `hcl.eval` evaluates it against real live upstream values!
	if exprNeedsDeferredDueToTransform(expr, v, invs) {
		return c.buildDeferredExpr(expr, ctx, invs, selfNodeID)
	}
	return ctyToIRValue(v), nil
}

func (c *hclCompiler) evalResourceBody(
	body hcl.Body,
	ctx *hcl.EvalContext,
	invs []*blockInventory,
	moduleNodeIDs map[string][]string,
	selfNodeID string,
	isTopLevel bool,
) (map[string]any, []string, error) {
	out := make(map[string]any)
	var dependsOn []string

	sb, ok := body.(*hclsyntax.Body)
	if !ok {
		attrs, diags := body.JustAttributes()
		if diags.HasErrors() {
			return nil, nil, fmt.Errorf("body attributes: %s", diags.Error())
		}
		for k, a := range attrs {
			if isTopLevel && isResourceMetaAttr(k) {
				if k == "depends_on" {
					dependsOn = extractDependsOn(a.Expr, invs, moduleNodeIDs)
				}
				continue
			}
			val, err := c.evalAttrExpr(k, a.Expr, ctx, invs, selfNodeID)
			if err != nil {
				return nil, nil, err
			}
			out[k] = val
		}
		return out, dependsOn, nil
	}

	// 1. Evaluate regular attributes.
	attrNames := make([]string, 0, len(sb.Attributes))
	for k := range sb.Attributes {
		attrNames = append(attrNames, k)
	}
	sort.Strings(attrNames)

	for _, k := range attrNames {
		a := sb.Attributes[k]
		if isTopLevel && isResourceMetaAttr(k) {
			if k == "depends_on" {
				dependsOn = extractDependsOn(a.Expr, invs, moduleNodeIDs)
			}
			continue
		}
		val, err := c.evalAttrExpr(k, a.Expr, ctx, invs, selfNodeID)
		if err != nil {
			return nil, nil, err
		}
		out[k] = val
	}

	// 2. Evaluate nested blocks and `dynamic "<name>"` blocks.
	blockLists := make(map[string][]any)
	for _, blk := range sb.Blocks {
		if isTopLevel && (blk.Type == "lifecycle" || blk.Type == "provisioner" || blk.Type == "connection") {
			continue
		}
		if blk.Type == "dynamic" {
			if len(blk.Labels) != 1 {
				return nil, nil, fmt.Errorf("dynamic block requires 1 label")
			}
			targetType := blk.Labels[0]
			items, err := c.evalDynamicBlock(blk, targetType, ctx, invs, moduleNodeIDs, selfNodeID)
			if err != nil {
				return nil, nil, err
			}
			blockLists[targetType] = append(blockLists[targetType], items...)
			continue
		}
		childMap, _, err := c.evalResourceBody(blk.Body, ctx, invs, moduleNodeIDs, selfNodeID, false)
		if err != nil {
			return nil, nil, fmt.Errorf("block %q: %w", blk.Type, err)
		}
		blockLists[blk.Type] = append(blockLists[blk.Type], childMap)
	}

	for btype, items := range blockLists {
		out[btype] = items
	}
	return out, dependsOn, nil
}

func (c *hclCompiler) evalDynamicBlock(
	dynBlk *hclsyntax.Block,
	targetType string,
	parentCtx *hcl.EvalContext,
	invs []*blockInventory,
	moduleNodeIDs map[string][]string,
	selfNodeID string,
) ([]any, error) {
	feAttr, ok := dynBlk.Body.Attributes["for_each"]
	if !ok {
		return nil, fmt.Errorf("dynamic %q missing required attribute 'for_each'", targetType)
	}
	feVal, diags := feAttr.Expr.Value(parentCtx)
	if diags.HasErrors() {
		return nil, fmt.Errorf("dynamic %q for_each: %s", targetType, diags.Error())
	}
	feVal, _ = feVal.UnmarkDeep()
	if feVal.IsNull() || !feVal.IsKnown() {
		return nil, nil
	}

	iterName := targetType
	if itAttr, ok := dynBlk.Body.Attributes["iterator"]; ok {
		if iv, d := itAttr.Expr.Value(parentCtx); !d.HasErrors() && iv.Type() == cty.String {
			iterName = iv.AsString()
		} else if travs := itAttr.Expr.Variables(); len(travs) == 1 {
			if r, ok := travs[0][0].(hcl.TraverseRoot); ok {
				iterName = r.Name
			}
		}
	}

	var contentBlock *hclsyntax.Block
	for _, b := range dynBlk.Body.Blocks {
		if b.Type == "content" {
			contentBlock = b
			break
		}
	}
	if contentBlock == nil {
		return nil, fmt.Errorf("dynamic %q missing 'content' block", targetType)
	}

	var results []any
	it := feVal.ElementIterator()
	for it.Next() {
		k, v := it.Element()
		childVars := make(map[string]cty.Value, len(parentCtx.Variables)+1)
		for vk, vv := range parentCtx.Variables {
			childVars[vk] = vv
		}
		childVars[iterName] = cty.ObjectVal(map[string]cty.Value{
			"key":   k,
			"value": v,
		})
		childCtx := &hcl.EvalContext{
			Variables: childVars,
			Functions: parentCtx.Functions,
		}
		m, _, err := c.evalResourceBody(contentBlock.Body, childCtx, invs, moduleNodeIDs, selfNodeID, false)
		if err != nil {
			return nil, fmt.Errorf("dynamic %q content: %w", targetType, err)
		}
		results = append(results, m)
	}
	return results, nil
}

func isResourceMetaAttr(name string) bool {
	switch name {
	case "count", "for_each", "depends_on", "provider":
		return true
	default:
		return false
	}
}

func extractDependsOn(expr hcl.Expression, invs []*blockInventory, moduleNodeIDs map[string][]string) []string {
	var deps []string
	seen := make(map[string]bool)
	addDep := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
			deps = append(deps, id)
		}
	}

	for _, trav := range expr.Variables() {
		if len(trav) < 2 {
			continue
		}
		root, ok := trav[0].(hcl.TraverseRoot)
		if !ok {
			continue
		}
		if root.Name == "module" {
			if mAttr, ok := trav[1].(hcl.TraverseAttr); ok {
				for _, id := range moduleNodeIDs[mAttr.Name] {
					addDep(id)
				}
			}
			continue
		}
		for _, inv := range invs {
			if (root.Name == "data" || root.Name == "ephemeral") && inv.kind == root.Name && len(trav) >= 3 {
				tAttr, ok1 := trav[1].(hcl.TraverseAttr)
				nAttr, ok2 := trav[2].(hcl.TraverseAttr)
				if ok1 && ok2 && inv.resType == tAttr.Name && inv.name == nAttr.Name {
					for _, inst := range inv.instances {
						addDep(inst.fullAddr)
					}
				}
			} else if inv.kind == "resource" {
				if nAttr, ok := trav[1].(hcl.TraverseAttr); ok && inv.resType == root.Name && inv.name == nAttr.Name {
					for _, inst := range inv.instances {
						addDep(inst.fullAddr)
					}
				}
			}
		}
	}
	sort.Strings(deps)
	return deps
}

// ctyToIRValue converts a cty.Value into Graph IR JSON values, decoding any embedded
// substate `$ref` sentinel string into `{"$ref": "<node_id>", "attr": "<attr_path>"}`.
func ctyToIRValue(val cty.Value) any {
	if val == cty.NilVal {
		return nil
	}
	val, _ = val.UnmarkDeep()
	if val.IsNull() {
		return nil
	}
	if !val.IsKnown() {
		return map[string]any{UnknownSentinelKey: true}
	}
	ty := val.Type()
	switch {
	case ty == cty.String:
		s := val.AsString()
		if nodeID, attrPath, ok := parseRefSentinel(s); ok {
			return map[string]any{
				"$ref": nodeID,
				"attr": attrPath,
			}
		}
		if parts, ok := splitEmbeddedRefs(s); ok {
			return map[string]any{
				"$concat": parts,
			}
		}
		return s
	case ty == cty.Bool:
		return val.True()
	case ty == cty.Number:
		bf := val.AsBigFloat()
		if bf.IsInt() {
			if iv, acc := bf.Int64(); acc == big.Exact {
				return iv
			}
		}
		f, _ := bf.Float64()
		return f
	case ty.IsListType() || ty.IsSetType() || ty.IsTupleType():
		elems := make([]any, 0, val.LengthInt())
		it := val.ElementIterator()
		for it.Next() {
			_, v := it.Element()
			elems = append(elems, ctyToIRValue(v))
		}
		return elems
	case ty.IsMapType() || ty.IsObjectType():
		m := make(map[string]any, val.LengthInt())
		it := val.ElementIterator()
		for it.Next() {
			k, v := it.Element()
			m[k.AsString()] = ctyToIRValue(v)
		}
		return m
	default:
		return CtyToJSON(val)
	}
}
