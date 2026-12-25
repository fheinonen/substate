package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-go/tfprotov5/tf5server"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6/tf6server"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// simulatedCloudDB persists created resources to a JSON file so cross-process
// crash recovery (SIGKILL chaos test) and console drift simulation work realistically.
type simulatedCloudDB struct {
	mu       sync.Mutex
	filePath string
	mem      map[string]map[string]any // key = type_name + ":" + id
}

func newSimulatedCloudDB(path string) *simulatedCloudDB {
	return &simulatedCloudDB{
		filePath: path,
		mem:      make(map[string]map[string]any),
	}
}

func (db *simulatedCloudDB) withLock(write bool, fn func(data map[string]map[string]any) error) error {
	db.mu.Lock()
	defer db.mu.Unlock()

	if db.filePath == "" {
		return fn(db.mem)
	}

	if err := os.MkdirAll(filepath.Dir(db.filePath), 0o755); err != nil {
		return err
	}
	// Lock a dedicated sidecar .lock file so atomic os.Rename of db.filePath never swaps
	// the locked inode out from under concurrent processes or leaves a truncated cloud DB
	// when testprovider receives SIGKILL (Pdeathsig) mid-write.
	lockFile, err := os.OpenFile(db.filePath+".lock", os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	defer lockFile.Close()

	lockType := syscall.LOCK_SH
	if write {
		lockType = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(lockFile.Fd()), lockType); err != nil {
		return err
	}
	defer syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)

	data := make(map[string]map[string]any)
	raw, err := os.ReadFile(db.filePath)
	if err == nil && len(raw) > 0 {
		if uerr := json.Unmarshal(raw, &data); uerr != nil {
			return fmt.Errorf("corrupt simulated cloud DB %s: %w", db.filePath, uerr)
		}
	}

	if err := fn(data); err != nil {
		return err
	}

	if write {
		encoded, err := json.MarshalIndent(data, "", "  ")
		if err != nil {
			return err
		}
		tmpPath := fmt.Sprintf("%s.tmp.%d.%d", db.filePath, os.Getpid(), time.Now().UnixNano())
		tf, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		if _, err := tf.Write(encoded); err != nil {
			tf.Close()
			_ = os.Remove(tmpPath)
			return err
		}
		if err := tf.Sync(); err != nil {
			tf.Close()
			_ = os.Remove(tmpPath)
			return err
		}
		if err := tf.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return err
		}
		if err := os.Rename(tmpPath, db.filePath); err != nil {
			_ = os.Remove(tmpPath)
			return err
		}
	}
	return nil
}

type resourceSpec struct {
	typeName    string
	attrs       []attrDef
	idAttr      string // primary key attr used to derive deterministic id if set
	forceNew    map[string]bool
	arnPrefix   string
	hasIdentity bool
}

type attrDef struct {
	name      string
	ty        tftypes.Type
	required  bool
	optional  bool
	computed  bool
	sensitive bool
}

var supportedResources = map[string]resourceSpec{
	"aws_s3_bucket": {
		typeName:    "aws_s3_bucket",
		idAttr:      "bucket",
		forceNew:    map[string]bool{"bucket": true, "region": true},
		arnPrefix:   "arn:aws:s3:::",
		hasIdentity: true,
		attrs: []attrDef{
			{name: "id", ty: tftypes.String, computed: true},
			{name: "arn", ty: tftypes.String, computed: true},
			{name: "bucket", ty: tftypes.String, required: true},
			{name: "region", ty: tftypes.String, optional: true, computed: true},
			{name: "bucket_domain_name", ty: tftypes.String, computed: true},
			{name: "secret_token", ty: tftypes.String, optional: true, sensitive: true},
			{name: "tags", ty: tftypes.Map{ElementType: tftypes.String}, optional: true},
		},
	},
	"aws_organizations_organizational_unit": {
		typeName:    "aws_organizations_organizational_unit",
		idAttr:      "name",
		forceNew:    map[string]bool{"parent_id": true},
		arnPrefix:   "arn:aws:organizations::111122223333:ou/o-example/",
		hasIdentity: true,
		attrs: []attrDef{
			{name: "id", ty: tftypes.String, computed: true},
			{name: "arn", ty: tftypes.String, computed: true},
			{name: "name", ty: tftypes.String, required: true},
			{name: "parent_id", ty: tftypes.String, required: true},
			{name: "tags", ty: tftypes.Map{ElementType: tftypes.String}, optional: true},
		},
	},
	"aws_vpc": {
		typeName:  "aws_vpc",
		idAttr:    "cidr_block",
		forceNew:  map[string]bool{"cidr_block": true, "region": true},
		arnPrefix: "arn:aws:ec2:eu-north-1:111122223333:vpc/",
		attrs: []attrDef{
			{name: "id", ty: tftypes.String, computed: true},
			{name: "arn", ty: tftypes.String, computed: true},
			{name: "cidr_block", ty: tftypes.String, required: true},
			{name: "region", ty: tftypes.String, optional: true, computed: true},
			{name: "default_route_table_id", ty: tftypes.String, computed: true},
			{name: "tags", ty: tftypes.Map{ElementType: tftypes.String}, optional: true},
		},
	},
	"aws_subnet": {
		typeName:  "aws_subnet",
		idAttr:    "cidr_block",
		forceNew:  map[string]bool{"vpc_id": true, "cidr_block": true},
		arnPrefix: "arn:aws:ec2:eu-north-1:111122223333:subnet/",
		attrs: []attrDef{
			{name: "id", ty: tftypes.String, computed: true},
			{name: "arn", ty: tftypes.String, computed: true},
			{name: "vpc_id", ty: tftypes.String, required: true},
			{name: "cidr_block", ty: tftypes.String, required: true},
			{name: "availability_zone", ty: tftypes.String, optional: true, computed: true},
			{name: "region", ty: tftypes.String, optional: true, computed: true},
			{name: "tags", ty: tftypes.Map{ElementType: tftypes.String}, optional: true},
		},
	},
	"aws_internet_gateway": {
		typeName:  "aws_internet_gateway",
		idAttr:    "vpc_id",
		forceNew:  map[string]bool{},
		arnPrefix: "arn:aws:ec2:eu-north-1:111122223333:internet-gateway/",
		attrs: []attrDef{
			{name: "id", ty: tftypes.String, computed: true},
			{name: "arn", ty: tftypes.String, computed: true},
			{name: "vpc_id", ty: tftypes.String, optional: true},
			{name: "region", ty: tftypes.String, optional: true, computed: true},
			{name: "tags", ty: tftypes.Map{ElementType: tftypes.String}, optional: true},
		},
	},
	"aws_route_table": {
		typeName:  "aws_route_table",
		idAttr:    "vpc_id",
		forceNew:  map[string]bool{"vpc_id": true},
		arnPrefix: "arn:aws:ec2:eu-north-1:111122223333:route-table/",
		attrs: []attrDef{
			{name: "id", ty: tftypes.String, computed: true},
			{name: "arn", ty: tftypes.String, computed: true},
			{name: "vpc_id", ty: tftypes.String, required: true},
			{name: "region", ty: tftypes.String, optional: true, computed: true},
			{name: "tags", ty: tftypes.Map{ElementType: tftypes.String}, optional: true},
		},
	},
	"aws_route": {
		typeName:  "aws_route",
		idAttr:    "destination_cidr_block",
		forceNew:  map[string]bool{"route_table_id": true, "destination_cidr_block": true},
		arnPrefix: "route-",
		attrs: []attrDef{
			{name: "id", ty: tftypes.String, computed: true},
			{name: "route_table_id", ty: tftypes.String, required: true},
			{name: "destination_cidr_block", ty: tftypes.String, required: true},
			{name: "gateway_id", ty: tftypes.String, optional: true},
			{name: "region", ty: tftypes.String, optional: true, computed: true},
		},
	},
	"aws_route_table_association": {
		typeName:  "aws_route_table_association",
		idAttr:    "subnet_id",
		forceNew:  map[string]bool{"subnet_id": true},
		arnPrefix: "rtbassoc-",
		attrs: []attrDef{
			{name: "id", ty: tftypes.String, computed: true},
			{name: "subnet_id", ty: tftypes.String, required: true},
			{name: "route_table_id", ty: tftypes.String, required: true},
			{name: "region", ty: tftypes.String, optional: true, computed: true},
		},
	},
}

var orgRootElemType = tftypes.Object{
	AttributeTypes: map[string]tftypes.Type{
		"id":   tftypes.String,
		"arn":  tftypes.String,
		"name": tftypes.String,
	},
}

var orgDataAttrs = []attrDef{
	{name: "id", ty: tftypes.String, computed: true},
	{name: "arn", ty: tftypes.String, computed: true},
	{name: "roots", ty: tftypes.List{ElementType: orgRootElemType}, computed: true},
}

var externalEchoDataAttrs = []attrDef{
	{name: "id", ty: tftypes.String, computed: true},
	{name: "input", ty: tftypes.String, optional: true},
	{name: "output", ty: tftypes.String, computed: true},
}

var azDataAttrs = []attrDef{
	{name: "id", ty: tftypes.String, computed: true},
	{name: "state", ty: tftypes.String, optional: true},
	{name: "names", ty: tftypes.List{ElementType: tftypes.String}, computed: true},
}

var ephemeralTokenAttrs = []attrDef{
	{name: "scope", ty: tftypes.String, required: true},
	{name: "token", ty: tftypes.String, computed: true},
}

var arnParseReturnType = tftypes.Object{
	AttributeTypes: map[string]tftypes.Type{
		"partition":  tftypes.String,
		"service":    tftypes.String,
		"region":     tftypes.String,
		"account_id": tftypes.String,
		"resource":   tftypes.String,
	},
}

var providerAttrs = []attrDef{
	{name: "region", ty: tftypes.String, optional: true},
	{name: "account_id", ty: tftypes.String, optional: true},
	{name: "state_file", ty: tftypes.String, optional: true},
}

type coreBackend struct {
	defaultRegion string
	accountID     string
	db            *simulatedCloudDB
	delayMs       int
}

func newCoreBackend() *coreBackend {
	delayMs := 0
	if s := os.Getenv("TESTPROVIDER_APPLY_DELAY_MS"); s != "" {
		delayMs, _ = strconv.Atoi(s)
	}
	return &coreBackend{
		defaultRegion: "eu-north-1",
		accountID:     "111122223333",
		db:            newSimulatedCloudDB(os.Getenv("TESTPROVIDER_STATE_FILE")),
		delayMs:       delayMs,
	}
}

func (c *coreBackend) configure(vals map[string]tftypes.Value) {
	if v, ok := vals["region"]; ok && v.IsKnown() && !v.IsNull() {
		var s string
		if v.As(&s) == nil && s != "" {
			c.defaultRegion = s
		}
	}
	if v, ok := vals["account_id"]; ok && v.IsKnown() && !v.IsNull() {
		var s string
		if v.As(&s) == nil && s != "" {
			c.accountID = s
		}
	}
	if v, ok := vals["state_file"]; ok && v.IsKnown() && !v.IsNull() {
		var s string
		if v.As(&s) == nil && s != "" {
			c.db = newSimulatedCloudDB(s)
		}
	}
}

func objType(attrs []attrDef) tftypes.Object {
	m := make(map[string]tftypes.Type, len(attrs))
	for _, a := range attrs {
		m[a.name] = a.ty
	}
	return tftypes.Object{AttributeTypes: m}
}

func identityObjType(spec resourceSpec) tftypes.Object {
	return tftypes.Object{
		AttributeTypes: map[string]tftypes.Type{
			"id":     tftypes.String,
			"region": tftypes.String,
		},
	}
}

func tfValToGoMap(v tftypes.Value) map[string]any {
	if !v.IsKnown() || v.IsNull() {
		return nil
	}
	var raw map[string]tftypes.Value
	if err := v.As(&raw); err != nil {
		return nil
	}
	out := make(map[string]any, len(raw))
	for k, ev := range raw {
		out[k] = tfValToGo(ev)
	}
	return out
}

func tfValToGo(v tftypes.Value) any {
	if !v.IsKnown() || v.IsNull() {
		return nil
	}
	if v.Type().Is(tftypes.String) {
		var s string
		_ = v.As(&s)
		return s
	}
	if v.Type().Is(tftypes.Bool) {
		var b bool
		_ = v.As(&b)
		return b
	}
	if _, ok := v.Type().(tftypes.Map); ok {
		var m map[string]tftypes.Value
		if v.As(&m) == nil {
			out := make(map[string]any, len(m))
			for mk, mv := range m {
				out[mk] = tfValToGo(mv)
			}
			return out
		}
	}
	return nil
}

func goMapToTfVal(spec resourceSpec, data map[string]any) tftypes.Value {
	ot := objType(spec.attrs)
	if data == nil {
		return tftypes.NewValue(ot, nil)
	}
	vals := make(map[string]tftypes.Value, len(spec.attrs))
	for _, a := range spec.attrs {
		raw, ok := data[a.name]
		if !ok || raw == nil {
			vals[a.name] = tftypes.NewValue(a.ty, nil)
			continue
		}
		if a.ty.Is(tftypes.String) {
			if s, ok := raw.(string); ok {
				vals[a.name] = tftypes.NewValue(tftypes.String, s)
			} else {
				vals[a.name] = tftypes.NewValue(tftypes.String, fmt.Sprint(raw))
			}
		} else if mt, ok := a.ty.(tftypes.Map); ok {
			if m, ok := raw.(map[string]any); ok {
				mv := make(map[string]tftypes.Value, len(m))
				for mk, item := range m {
					if item == nil {
						mv[mk] = tftypes.NewValue(mt.ElementType, nil)
					} else {
						mv[mk] = tftypes.NewValue(tftypes.String, fmt.Sprint(item))
					}
				}
				vals[a.name] = tftypes.NewValue(a.ty, mv)
			} else {
				vals[a.name] = tftypes.NewValue(a.ty, nil)
			}
		} else {
			vals[a.name] = tftypes.NewValue(a.ty, nil)
		}
	}
	return tftypes.NewValue(ot, vals)
}

func deriveResourceID(spec resourceSpec, accountID string, m map[string]any) string {
	keyPart := ""
	if v, ok := m[spec.idAttr]; ok && v != nil {
		keyPart = fmt.Sprint(v)
	}
	// Include tags.Name if present to disambiguate multiple route tables/subnets in the same VPC.
	if tags, ok := m["tags"].(map[string]any); ok {
		if n, ok := tags["Name"]; ok && n != nil {
			keyPart = keyPart + "-" + fmt.Sprint(n)
		}
	}
	clean := strings.NewReplacer("/", "-", ":", "-", " ", "-").Replace(keyPart)
	switch spec.typeName {
	case "aws_s3_bucket":
		return fmt.Sprint(m["bucket"])
	case "aws_organizations_organizational_unit":
		return "ou-" + clean
	case "aws_vpc":
		return "vpc-" + clean
	case "aws_subnet":
		return "subnet-" + clean
	case "aws_internet_gateway":
		return "igw-" + clean
	case "aws_route_table":
		return "rtb-" + clean
	case "aws_route":
		return fmt.Sprintf("r-%s-%s", fmt.Sprint(m["route_table_id"]), clean)
	case "aws_route_table_association":
		return fmt.Sprintf("rtbassoc-%s", clean)
	default:
		return accountID + "-" + clean
	}
}

func (c *coreBackend) plan(typeName string, priorVal, proposedVal tftypes.Value) (tftypes.Value, []string, tftypes.Value, error) {
	spec, ok := supportedResources[typeName]
	if !ok {
		return tftypes.Value{}, nil, tftypes.Value{}, fmt.Errorf("unknown resource type %s", typeName)
	}
	ot := objType(spec.attrs)

	// Delete plan.
	if proposedVal.IsNull() {
		return tftypes.NewValue(ot, nil), nil, tftypes.Value{}, nil
	}

	var priorMap map[string]tftypes.Value
	if priorVal.IsKnown() && !priorVal.IsNull() {
		_ = priorVal.As(&priorMap)
	}
	var propMap map[string]tftypes.Value
	_ = proposedVal.As(&propMap)

	var requiresReplace []string
	if priorMap != nil {
		for attr := range spec.forceNew {
			pv := priorMap[attr]
			nv := propMap[attr]
			if !nv.IsKnown() || (pv.IsKnown() && !pv.Equal(nv)) {
				requiresReplace = append(requiresReplace, attr)
			}
		}
	}

	planned := make(map[string]tftypes.Value, len(spec.attrs))
	isCreate := priorMap == nil || len(requiresReplace) > 0

	for _, a := range spec.attrs {
		nv := propMap[a.name]
		if a.name == "region" && nv.IsKnown() && nv.IsNull() {
			if !isCreate && priorMap["region"].IsKnown() && !priorMap["region"].IsNull() {
				planned[a.name] = priorMap["region"]
			} else {
				planned[a.name] = tftypes.NewValue(tftypes.String, c.defaultRegion)
			}
			continue
		}
		if a.computed && !a.optional && !a.required {
			if !isCreate && priorMap != nil && priorMap[a.name].IsKnown() && !priorMap[a.name].IsNull() {
				planned[a.name] = priorMap[a.name]
			} else {
				planned[a.name] = tftypes.NewValue(a.ty, tftypes.UnknownValue)
			}
			continue
		}
		planned[a.name] = nv
	}

	var plannedID tftypes.Value
	if spec.hasIdentity {
		idAttrVal := planned["id"]
		regVal := planned["region"]
		if !regVal.IsKnown() || regVal.IsNull() {
			regVal = tftypes.NewValue(tftypes.String, c.defaultRegion)
		}
		plannedID = tftypes.NewValue(identityObjType(spec), map[string]tftypes.Value{
			"id":     idAttrVal,
			"region": regVal,
		})
	}
	return tftypes.NewValue(ot, planned), requiresReplace, plannedID, nil
}

func (c *coreBackend) apply(typeName string, priorVal, plannedVal tftypes.Value) (tftypes.Value, []byte, tftypes.Value, error) {
	spec, ok := supportedResources[typeName]
	if !ok {
		return tftypes.Value{}, nil, tftypes.Value{}, fmt.Errorf("unknown resource type %s", typeName)
	}
	if c.delayMs > 0 {
		time.Sleep(time.Duration(c.delayMs) * time.Millisecond)
	}
	ot := objType(spec.attrs)

	// Delete.
	if plannedVal.IsNull() {
		priorData := tfValToGoMap(priorVal)
		if priorData != nil {
			if id, ok := priorData["id"].(string); ok && id != "" {
				key := c.accountID + ":" + typeName + ":" + id
				_ = c.db.withLock(true, func(data map[string]map[string]any) error {
					delete(data, key)
					return nil
				})
			}
		}
		return tftypes.NewValue(ot, nil), nil, tftypes.Value{}, nil
	}

	m := tfValToGoMap(plannedVal)
	if m == nil {
		m = map[string]any{}
	}
	if m["region"] == nil || m["region"] == "" {
		if hasAttr(spec, "region") {
			m["region"] = c.defaultRegion
		}
	}

	id, _ := m["id"].(string)
	if id == "" {
		id = deriveResourceID(spec, c.accountID, m)
		m["id"] = id
	}
	if hasAttr(spec, "arn") {
		m["arn"] = spec.arnPrefix + id
	}
	if spec.typeName == "aws_s3_bucket" {
		m["bucket_domain_name"] = fmt.Sprintf("%s.s3.amazonaws.com", id)
	}
	if spec.typeName == "aws_vpc" {
		m["default_route_table_id"] = "rtb-default-" + id
	}

	key := c.accountID + ":" + typeName + ":" + id
	if err := c.db.withLock(true, func(data map[string]map[string]any) error {
		data[key] = m
		return nil
	}); err != nil {
		return tftypes.Value{}, nil, tftypes.Value{}, err
	}

	priv := []byte(fmt.Sprintf(`{"e2e_provider":"testprovider","account":"%s","id":"%s"}`, c.accountID, id))
	var newID tftypes.Value
	if spec.hasIdentity {
		reg, _ := m["region"].(string)
		if reg == "" {
			reg = c.defaultRegion
		}
		newID = tftypes.NewValue(identityObjType(spec), map[string]tftypes.Value{
			"id":     tftypes.NewValue(tftypes.String, id),
			"region": tftypes.NewValue(tftypes.String, reg),
		})
	}
	return goMapToTfVal(spec, m), priv, newID, nil
}

func (c *coreBackend) read(typeName string, currentVal tftypes.Value) (tftypes.Value, []byte, tftypes.Value, error) {
	spec, ok := supportedResources[typeName]
	if !ok {
		return tftypes.Value{}, nil, tftypes.Value{}, fmt.Errorf("unknown resource type %s", typeName)
	}
	ot := objType(spec.attrs)
	cur := tfValToGoMap(currentVal)
	if cur == nil {
		return tftypes.NewValue(ot, nil), nil, tftypes.Value{}, nil
	}
	id, _ := cur["id"].(string)
	if id == "" {
		// Allow crash-recovery lookup by deterministic planned identifiers when ID wasn't persisted yet!
		id = deriveResourceID(spec, c.accountID, cur)
	}
	key := c.accountID + ":" + typeName + ":" + id

	var found map[string]any
	_ = c.db.withLock(false, func(data map[string]map[string]any) error {
		if rec, ok := data[key]; ok {
			cp := make(map[string]any, len(rec))
			for k, v := range rec {
				cp[k] = v
			}
			found = cp
		}
		return nil
	})
	if found == nil {
		// Resource does not exist remotely.
		return tftypes.NewValue(ot, nil), nil, tftypes.Value{}, nil
	}
	priv := []byte(fmt.Sprintf(`{"e2e_provider":"testprovider","account":"%s","id":"%s"}`, c.accountID, id))
	var newID tftypes.Value
	if spec.hasIdentity {
		reg, _ := found["region"].(string)
		if reg == "" {
			reg = c.defaultRegion
		}
		newID = tftypes.NewValue(identityObjType(spec), map[string]tftypes.Value{
			"id":     tftypes.NewValue(tftypes.String, id),
			"region": tftypes.NewValue(tftypes.String, reg),
		})
	}
	return goMapToTfVal(spec, found), priv, newID, nil
}

func dataAttrsForType(typeName string) ([]attrDef, error) {
	switch typeName {
	case "aws_organizations_organization":
		return orgDataAttrs, nil
	case "external_echo":
		return externalEchoDataAttrs, nil
	case "aws_availability_zones":
		return azDataAttrs, nil
	default:
		return nil, fmt.Errorf("unknown data source %s", typeName)
	}
}

func (c *coreBackend) readData(typeName string, cfg tftypes.Value) (tftypes.Value, tftypes.Type, error) {
	switch typeName {
	case "aws_organizations_organization":
		rootObj := tftypes.NewValue(orgRootElemType, map[string]tftypes.Value{
			"id":   tftypes.NewValue(tftypes.String, "r-0001"),
			"arn":  tftypes.NewValue(tftypes.String, "arn:aws:organizations::111122223333:root/o-example/r-0001"),
			"name": tftypes.NewValue(tftypes.String, "Root"),
		})
		ty := objType(orgDataAttrs)
		return tftypes.NewValue(ty, map[string]tftypes.Value{
			"id":    tftypes.NewValue(tftypes.String, "o-example"),
			"arn":   tftypes.NewValue(tftypes.String, "arn:aws:organizations::111122223333:organization/o-example"),
			"roots": tftypes.NewValue(tftypes.List{ElementType: orgRootElemType}, []tftypes.Value{rootObj}),
		}), ty, nil
	case "external_echo":
		input := ""
		if cfg.IsKnown() && !cfg.IsNull() {
			var m map[string]tftypes.Value
			if err := cfg.As(&m); err == nil {
				if iv, ok := m["input"]; ok && iv.IsKnown() && !iv.IsNull() {
					_ = iv.As(&input)
				}
			}
		}
		ty := objType(externalEchoDataAttrs)
		return tftypes.NewValue(ty, map[string]tftypes.Value{
			"id":     tftypes.NewValue(tftypes.String, "ext-"+input),
			"input":  tftypes.NewValue(tftypes.String, input),
			"output": tftypes.NewValue(tftypes.String, "echo:"+input),
		}), ty, nil
	case "aws_availability_zones":
		stateFilter := "available"
		if cfg.IsKnown() && !cfg.IsNull() {
			var m map[string]tftypes.Value
			if err := cfg.As(&m); err == nil {
				if sv, ok := m["state"]; ok && sv.IsKnown() && !sv.IsNull() {
					_ = sv.As(&stateFilter)
				}
			}
		}
		reg := c.defaultRegion
		if reg == "" {
			reg = "eu-north-1"
		}
		ty := objType(azDataAttrs)
		return tftypes.NewValue(ty, map[string]tftypes.Value{
			"id":    tftypes.NewValue(tftypes.String, reg),
			"state": tftypes.NewValue(tftypes.String, stateFilter),
			"names": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{
				tftypes.NewValue(tftypes.String, reg+"a"),
				tftypes.NewValue(tftypes.String, reg+"b"),
			}),
		}), ty, nil
	default:
		return tftypes.Value{}, nil, fmt.Errorf("unknown data source %s", typeName)
	}
}

func (c *coreBackend) openEphemeral(typeName string, cfg tftypes.Value) (tftypes.Value, tftypes.Type, []byte, error) {
	if typeName != "aws_ephemeral_token" {
		return tftypes.Value{}, nil, nil, fmt.Errorf("unknown ephemeral resource %s", typeName)
	}
	scope := "default"
	if cfg.IsKnown() && !cfg.IsNull() {
		var m map[string]tftypes.Value
		if err := cfg.As(&m); err == nil {
			if sv, ok := m["scope"]; ok && sv.IsKnown() && !sv.IsNull() {
				_ = sv.As(&scope)
			}
		}
	}
	ty := objType(ephemeralTokenAttrs)
	val := tftypes.NewValue(ty, map[string]tftypes.Value{
		"scope": tftypes.NewValue(tftypes.String, scope),
		"token": tftypes.NewValue(tftypes.String, "ephemeral-secret-"+scope),
	})
	return val, ty, []byte("eph-handle:" + scope), nil
}

func (c *coreBackend) callFunction(name string, args []tftypes.Value) (tftypes.Value, tftypes.Type, error) {
	switch name {
	case "arn_parse":
		if len(args) != 1 {
			return tftypes.Value{}, nil, fmt.Errorf("arn_parse expects 1 argument")
		}
		var raw string
		if err := args[0].As(&raw); err != nil {
			return tftypes.Value{}, nil, err
		}
		parts := strings.SplitN(raw, ":", 6)
		if len(parts) < 6 || parts[0] != "arn" {
			return tftypes.Value{}, nil, fmt.Errorf("invalid ARN %q", raw)
		}
		return tftypes.NewValue(arnParseReturnType, map[string]tftypes.Value{
			"partition":  tftypes.NewValue(tftypes.String, parts[1]),
			"service":    tftypes.NewValue(tftypes.String, parts[2]),
			"region":     tftypes.NewValue(tftypes.String, parts[3]),
			"account_id": tftypes.NewValue(tftypes.String, parts[4]),
			"resource":   tftypes.NewValue(tftypes.String, parts[5]),
		}), arnParseReturnType, nil
	case "tag_join":
		if len(args) != 2 {
			return tftypes.Value{}, nil, fmt.Errorf("tag_join expects 2 arguments")
		}
		var a, b string
		if err := args[0].As(&a); err != nil {
			return tftypes.Value{}, nil, err
		}
		if err := args[1].As(&b); err != nil {
			return tftypes.Value{}, nil, err
		}
		return tftypes.NewValue(tftypes.String, a+"::"+b), tftypes.String, nil
	default:
		return tftypes.Value{}, nil, fmt.Errorf("unknown provider function %q", name)
	}
}

func hasAttr(spec resourceSpec, name string) bool {
	for _, a := range spec.attrs {
		if a.name == name {
			return true
		}
	}
	return false
}

// ======================= Protocol v6 Server =======================

type providerV6 struct {
	core *coreBackend
}

func (p *providerV6) GetMetadata(ctx context.Context, req *tfprotov6.GetMetadataRequest) (*tfprotov6.GetMetadataResponse, error) {
	var res []tfprotov6.ResourceMetadata
	for name := range supportedResources {
		res = append(res, tfprotov6.ResourceMetadata{TypeName: name})
	}
	return &tfprotov6.GetMetadataResponse{
		Resources: res,
		DataSources: []tfprotov6.DataSourceMetadata{
			{TypeName: "aws_organizations_organization"},
			{TypeName: "external_echo"},
		},
	}, nil
}

func v6Attrs(defs []attrDef) []*tfprotov6.SchemaAttribute {
	out := make([]*tfprotov6.SchemaAttribute, 0, len(defs))
	for _, a := range defs {
		out = append(out, &tfprotov6.SchemaAttribute{
			Name:      a.name,
			Type:      a.ty,
			Required:  a.required,
			Optional:  a.optional,
			Computed:  a.computed,
			Sensitive: a.sensitive,
		})
	}
	return out
}

func (p *providerV6) GetProviderSchema(ctx context.Context, req *tfprotov6.GetProviderSchemaRequest) (*tfprotov6.GetProviderSchemaResponse, error) {
	resSchemas := make(map[string]*tfprotov6.Schema, len(supportedResources))
	for name, spec := range supportedResources {
		resSchemas[name] = &tfprotov6.Schema{
			Version: 1,
			Block:   &tfprotov6.SchemaBlock{Attributes: v6Attrs(spec.attrs)},
		}
	}
	return &tfprotov6.GetProviderSchemaResponse{
		Provider: &tfprotov6.Schema{
			Version: 0,
			Block:   &tfprotov6.SchemaBlock{Attributes: v6Attrs(providerAttrs)},
		},
		ResourceSchemas: resSchemas,
		DataSourceSchemas: map[string]*tfprotov6.Schema{
			"aws_organizations_organization": {
				Version: 0,
				Block:   &tfprotov6.SchemaBlock{Attributes: v6Attrs(orgDataAttrs)},
			},
			"external_echo": {
				Version: 0,
				Block:   &tfprotov6.SchemaBlock{Attributes: v6Attrs(externalEchoDataAttrs)},
			},
			"aws_availability_zones": {
				Version: 0,
				Block:   &tfprotov6.SchemaBlock{Attributes: v6Attrs(azDataAttrs)},
			},
		},
		EphemeralResourceSchemas: map[string]*tfprotov6.Schema{
			"aws_ephemeral_token": {
				Version: 0,
				Block:   &tfprotov6.SchemaBlock{Attributes: v6Attrs(ephemeralTokenAttrs)},
			},
		},
		Functions: v6FunctionSpecs(),
	}, nil
}

func (p *providerV6) GetResourceIdentitySchemas(ctx context.Context, req *tfprotov6.GetResourceIdentitySchemasRequest) (*tfprotov6.GetResourceIdentitySchemasResponse, error) {
	out := map[string]*tfprotov6.ResourceIdentitySchema{}
	for name, spec := range supportedResources {
		if spec.hasIdentity {
			out[name] = &tfprotov6.ResourceIdentitySchema{
				Version: 0,
				IdentityAttributes: []*tfprotov6.ResourceIdentitySchemaAttribute{
					{Name: "id", Type: tftypes.String, RequiredForImport: true},
					{Name: "region", Type: tftypes.String, OptionalForImport: true},
				},
			}
		}
	}
	return &tfprotov6.GetResourceIdentitySchemasResponse{IdentitySchemas: out}, nil
}

func (p *providerV6) ValidateProviderConfig(ctx context.Context, req *tfprotov6.ValidateProviderConfigRequest) (*tfprotov6.ValidateProviderConfigResponse, error) {
	return &tfprotov6.ValidateProviderConfigResponse{PreparedConfig: req.Config}, nil
}

func (p *providerV6) ConfigureProvider(ctx context.Context, req *tfprotov6.ConfigureProviderRequest) (*tfprotov6.ConfigureProviderResponse, error) {
	if req.Config != nil {
		v, err := req.Config.Unmarshal(objType(providerAttrs))
		if err == nil && v.IsKnown() && !v.IsNull() {
			var vals map[string]tftypes.Value
			if v.As(&vals) == nil {
				p.core.configure(vals)
			}
		}
	}
	return &tfprotov6.ConfigureProviderResponse{}, nil
}

func (p *providerV6) StopProvider(ctx context.Context, req *tfprotov6.StopProviderRequest) (*tfprotov6.StopProviderResponse, error) {
	return &tfprotov6.StopProviderResponse{}, nil
}

func (p *providerV6) ValidateResourceConfig(ctx context.Context, req *tfprotov6.ValidateResourceConfigRequest) (*tfprotov6.ValidateResourceConfigResponse, error) {
	return &tfprotov6.ValidateResourceConfigResponse{}, nil
}

func (p *providerV6) UpgradeResourceState(ctx context.Context, req *tfprotov6.UpgradeResourceStateRequest) (*tfprotov6.UpgradeResourceStateResponse, error) {
	return &tfprotov6.UpgradeResourceStateResponse{}, nil
}

func (p *providerV6) UpgradeResourceIdentity(ctx context.Context, req *tfprotov6.UpgradeResourceIdentityRequest) (*tfprotov6.UpgradeResourceIdentityResponse, error) {
	return &tfprotov6.UpgradeResourceIdentityResponse{}, nil
}

func (p *providerV6) ReadResource(ctx context.Context, req *tfprotov6.ReadResourceRequest) (*tfprotov6.ReadResourceResponse, error) {
	spec := supportedResources[req.TypeName]
	cur, err := req.CurrentState.Unmarshal(objType(spec.attrs))
	if err != nil {
		return nil, err
	}
	newVal, priv, newID, err := p.core.read(req.TypeName, cur)
	if err != nil {
		return nil, err
	}
	dv, err := tfprotov6.NewDynamicValue(objType(spec.attrs), newVal)
	if err != nil {
		return nil, err
	}
	resp := &tfprotov6.ReadResourceResponse{NewState: &dv, Private: priv}
	if spec.hasIdentity && newID.IsKnown() && !newID.IsNull() {
		idDv, _ := tfprotov6.NewDynamicValue(identityObjType(spec), newID)
		resp.NewIdentity = &tfprotov6.ResourceIdentityData{IdentityData: &idDv}
	}
	return resp, nil
}

func (p *providerV6) PlanResourceChange(ctx context.Context, req *tfprotov6.PlanResourceChangeRequest) (*tfprotov6.PlanResourceChangeResponse, error) {
	spec := supportedResources[req.TypeName]
	ot := objType(spec.attrs)
	prior, err := req.PriorState.Unmarshal(ot)
	if err != nil {
		return nil, err
	}
	prop, err := req.ProposedNewState.Unmarshal(ot)
	if err != nil {
		return nil, err
	}
	planned, replaceAttrs, plannedID, err := p.core.plan(req.TypeName, prior, prop)
	if err != nil {
		return nil, err
	}
	dv, err := tfprotov6.NewDynamicValue(ot, planned)
	if err != nil {
		return nil, err
	}
	var reqReplace []*tftypes.AttributePath
	for _, a := range replaceAttrs {
		reqReplace = append(reqReplace, tftypes.NewAttributePath().WithAttributeName(a))
	}
	resp := &tfprotov6.PlanResourceChangeResponse{
		PlannedState:    &dv,
		RequiresReplace: reqReplace,
		PlannedPrivate:  req.PriorPrivate,
	}
	if spec.hasIdentity && plannedID.IsKnown() && !plannedID.IsNull() {
		idDv, _ := tfprotov6.NewDynamicValue(identityObjType(spec), plannedID)
		resp.PlannedIdentity = &tfprotov6.ResourceIdentityData{IdentityData: &idDv}
	}
	return resp, nil
}

func (p *providerV6) ApplyResourceChange(ctx context.Context, req *tfprotov6.ApplyResourceChangeRequest) (*tfprotov6.ApplyResourceChangeResponse, error) {
	spec := supportedResources[req.TypeName]
	ot := objType(spec.attrs)
	prior, err := req.PriorState.Unmarshal(ot)
	if err != nil {
		return nil, err
	}
	planned, err := req.PlannedState.Unmarshal(ot)
	if err != nil {
		return nil, err
	}
	newVal, priv, newID, err := p.core.apply(req.TypeName, prior, planned)
	if err != nil {
		return nil, err
	}
	dv, err := tfprotov6.NewDynamicValue(ot, newVal)
	if err != nil {
		return nil, err
	}
	resp := &tfprotov6.ApplyResourceChangeResponse{NewState: &dv, Private: priv}
	if spec.hasIdentity && newID.IsKnown() && !newID.IsNull() {
		idDv, _ := tfprotov6.NewDynamicValue(identityObjType(spec), newID)
		resp.NewIdentity = &tfprotov6.ResourceIdentityData{IdentityData: &idDv}
	}
	if wantsPartialError(planned) {
		resp.Diagnostics = append(resp.Diagnostics, &tfprotov6.Diagnostic{
			Severity: tfprotov6.DiagnosticSeverityError,
			Summary:  "Simulated partial apply error after resource creation",
		})
	}
	return resp, nil
}

func wantsPartialError(planned tftypes.Value) bool {
	if !planned.IsKnown() || planned.IsNull() {
		return false
	}
	m := tfValToGoMap(planned)
	if m == nil {
		return false
	}
	tags, ok := m["tags"].(map[string]any)
	if !ok {
		return false
	}
	v, _ := tags["__test_partial_error"].(string)
	return v == "true"
}

func (p *providerV6) ImportResourceState(ctx context.Context, req *tfprotov6.ImportResourceStateRequest) (*tfprotov6.ImportResourceStateResponse, error) {
	return &tfprotov6.ImportResourceStateResponse{}, nil
}

func (p *providerV6) MoveResourceState(ctx context.Context, req *tfprotov6.MoveResourceStateRequest) (*tfprotov6.MoveResourceStateResponse, error) {
	return &tfprotov6.MoveResourceStateResponse{}, nil
}

func (p *providerV6) GenerateResourceConfig(ctx context.Context, req *tfprotov6.GenerateResourceConfigRequest) (*tfprotov6.GenerateResourceConfigResponse, error) {
	return &tfprotov6.GenerateResourceConfigResponse{}, nil
}

func (p *providerV6) ValidateDataResourceConfig(ctx context.Context, req *tfprotov6.ValidateDataResourceConfigRequest) (*tfprotov6.ValidateDataResourceConfigResponse, error) {
	return &tfprotov6.ValidateDataResourceConfigResponse{}, nil
}

func (p *providerV6) ReadDataSource(ctx context.Context, req *tfprotov6.ReadDataSourceRequest) (*tfprotov6.ReadDataSourceResponse, error) {
	attrs, err := dataAttrsForType(req.TypeName)
	if err != nil {
		return nil, err
	}
	var cfg tftypes.Value
	if req.Config != nil {
		cfg, err = req.Config.Unmarshal(objType(attrs))
		if err != nil {
			return nil, err
		}
	}
	val, ty, err := p.core.readData(req.TypeName, cfg)
	if err != nil {
		return nil, err
	}
	dv, err := tfprotov6.NewDynamicValue(ty, val)
	if err != nil {
		return nil, err
	}
	return &tfprotov6.ReadDataSourceResponse{State: &dv}, nil
}

func v6FunctionSpecs() map[string]*tfprotov6.Function {
	return map[string]*tfprotov6.Function{
		"arn_parse": {
			Parameters: []*tfprotov6.FunctionParameter{{Name: "arn", Type: tftypes.String}},
			Return:     &tfprotov6.FunctionReturn{Type: arnParseReturnType},
		},
		"tag_join": {
			Parameters: []*tfprotov6.FunctionParameter{
				{Name: "prefix", Type: tftypes.String},
				{Name: "suffix", Type: tftypes.String},
			},
			Return: &tfprotov6.FunctionReturn{Type: tftypes.String},
		},
	}
}

func (p *providerV6) CallFunction(ctx context.Context, req *tfprotov6.CallFunctionRequest) (*tfprotov6.CallFunctionResponse, error) {
	specs := v6FunctionSpecs()
	spec, ok := specs[req.Name]
	if !ok {
		return &tfprotov6.CallFunctionResponse{
			Error: &tfprotov6.FunctionError{Text: fmt.Sprintf("unknown function %q", req.Name)},
		}, nil
	}
	args := make([]tftypes.Value, len(req.Arguments))
	for i, dv := range req.Arguments {
		var pt tftypes.Type = tftypes.DynamicPseudoType
		if i < len(spec.Parameters) {
			pt = spec.Parameters[i].Type
		}
		v, err := dv.Unmarshal(pt)
		if err != nil {
			return &tfprotov6.CallFunctionResponse{Error: &tfprotov6.FunctionError{Text: err.Error()}}, nil
		}
		args[i] = v
	}
	resVal, resTy, err := p.core.callFunction(req.Name, args)
	if err != nil {
		return &tfprotov6.CallFunctionResponse{Error: &tfprotov6.FunctionError{Text: err.Error()}}, nil
	}
	dv, err := tfprotov6.NewDynamicValue(resTy, resVal)
	if err != nil {
		return nil, err
	}
	return &tfprotov6.CallFunctionResponse{Result: &dv}, nil
}

func (p *providerV6) GetFunctions(ctx context.Context, req *tfprotov6.GetFunctionsRequest) (*tfprotov6.GetFunctionsResponse, error) {
	return &tfprotov6.GetFunctionsResponse{Functions: v6FunctionSpecs()}, nil
}

func (p *providerV6) ValidateEphemeralResourceConfig(ctx context.Context, req *tfprotov6.ValidateEphemeralResourceConfigRequest) (*tfprotov6.ValidateEphemeralResourceConfigResponse, error) {
	return &tfprotov6.ValidateEphemeralResourceConfigResponse{}, nil
}

func (p *providerV6) OpenEphemeralResource(ctx context.Context, req *tfprotov6.OpenEphemeralResourceRequest) (*tfprotov6.OpenEphemeralResourceResponse, error) {
	var cfg tftypes.Value
	var err error
	if req.Config != nil {
		cfg, err = req.Config.Unmarshal(objType(ephemeralTokenAttrs))
		if err != nil {
			return nil, err
		}
	}
	val, ty, priv, err := p.core.openEphemeral(req.TypeName, cfg)
	if err != nil {
		return nil, err
	}
	dv, err := tfprotov6.NewDynamicValue(ty, val)
	if err != nil {
		return nil, err
	}
	return &tfprotov6.OpenEphemeralResourceResponse{
		Result:  &dv,
		Private: priv,
	}, nil
}

func (p *providerV6) RenewEphemeralResource(ctx context.Context, req *tfprotov6.RenewEphemeralResourceRequest) (*tfprotov6.RenewEphemeralResourceResponse, error) {
	return &tfprotov6.RenewEphemeralResourceResponse{}, nil
}

func (p *providerV6) CloseEphemeralResource(ctx context.Context, req *tfprotov6.CloseEphemeralResourceRequest) (*tfprotov6.CloseEphemeralResourceResponse, error) {
	return &tfprotov6.CloseEphemeralResourceResponse{}, nil
}

// ======================= Protocol v5 Server =======================

type providerV5 struct {
	core *coreBackend
}

func v5Attrs(defs []attrDef) []*tfprotov5.SchemaAttribute {
	out := make([]*tfprotov5.SchemaAttribute, 0, len(defs))
	for _, a := range defs {
		out = append(out, &tfprotov5.SchemaAttribute{
			Name:      a.name,
			Type:      a.ty,
			Required:  a.required,
			Optional:  a.optional,
			Computed:  a.computed,
			Sensitive: a.sensitive,
		})
	}
	return out
}

func (p *providerV5) GetMetadata(ctx context.Context, req *tfprotov5.GetMetadataRequest) (*tfprotov5.GetMetadataResponse, error) {
	var res []tfprotov5.ResourceMetadata
	for name := range supportedResources {
		res = append(res, tfprotov5.ResourceMetadata{TypeName: name})
	}
	return &tfprotov5.GetMetadataResponse{
		Resources:   res,
		DataSources: []tfprotov5.DataSourceMetadata{{TypeName: "aws_organizations_organization"}, {TypeName: "aws_availability_zones"}},
	}, nil
}

func v5FunctionSpecs() map[string]*tfprotov5.Function {
	return map[string]*tfprotov5.Function{
		"arn_parse": {
			Parameters: []*tfprotov5.FunctionParameter{{Name: "arn", Type: tftypes.String}},
			Return:     &tfprotov5.FunctionReturn{Type: arnParseReturnType},
		},
		"tag_join": {
			Parameters: []*tfprotov5.FunctionParameter{
				{Name: "prefix", Type: tftypes.String},
				{Name: "suffix", Type: tftypes.String},
			},
			Return: &tfprotov5.FunctionReturn{Type: tftypes.String},
		},
	}
}

func (p *providerV5) GetProviderSchema(ctx context.Context, req *tfprotov5.GetProviderSchemaRequest) (*tfprotov5.GetProviderSchemaResponse, error) {
	resSchemas := make(map[string]*tfprotov5.Schema, len(supportedResources))
	for name, spec := range supportedResources {
		resSchemas[name] = &tfprotov5.Schema{
			Version: 1,
			Block:   &tfprotov5.SchemaBlock{Attributes: v5Attrs(spec.attrs)},
		}
	}
	return &tfprotov5.GetProviderSchemaResponse{
		Provider: &tfprotov5.Schema{
			Version: 0,
			Block:   &tfprotov5.SchemaBlock{Attributes: v5Attrs(providerAttrs)},
		},
		ResourceSchemas: resSchemas,
		DataSourceSchemas: map[string]*tfprotov5.Schema{
			"aws_organizations_organization": {
				Version: 0,
				Block:   &tfprotov5.SchemaBlock{Attributes: v5Attrs(orgDataAttrs)},
			},
			"external_echo": {
				Version: 0,
				Block:   &tfprotov5.SchemaBlock{Attributes: v5Attrs(externalEchoDataAttrs)},
			},
			"aws_availability_zones": {
				Version: 0,
				Block:   &tfprotov5.SchemaBlock{Attributes: v5Attrs(azDataAttrs)},
			},
		},
		EphemeralResourceSchemas: map[string]*tfprotov5.Schema{
			"aws_ephemeral_token": {
				Version: 0,
				Block:   &tfprotov5.SchemaBlock{Attributes: v5Attrs(ephemeralTokenAttrs)},
			},
		},
		Functions: v5FunctionSpecs(),
	}, nil
}

func (p *providerV5) GetResourceIdentitySchemas(ctx context.Context, req *tfprotov5.GetResourceIdentitySchemasRequest) (*tfprotov5.GetResourceIdentitySchemasResponse, error) {
	out := map[string]*tfprotov5.ResourceIdentitySchema{}
	for name, spec := range supportedResources {
		if spec.hasIdentity {
			out[name] = &tfprotov5.ResourceIdentitySchema{
				Version: 0,
				IdentityAttributes: []*tfprotov5.ResourceIdentitySchemaAttribute{
					{Name: "id", Type: tftypes.String, RequiredForImport: true},
					{Name: "region", Type: tftypes.String, OptionalForImport: true},
				},
			}
		}
	}
	return &tfprotov5.GetResourceIdentitySchemasResponse{IdentitySchemas: out}, nil
}

func (p *providerV5) PrepareProviderConfig(ctx context.Context, req *tfprotov5.PrepareProviderConfigRequest) (*tfprotov5.PrepareProviderConfigResponse, error) {
	return &tfprotov5.PrepareProviderConfigResponse{PreparedConfig: req.Config}, nil
}

func (p *providerV5) ConfigureProvider(ctx context.Context, req *tfprotov5.ConfigureProviderRequest) (*tfprotov5.ConfigureProviderResponse, error) {
	if req.Config != nil {
		v, err := req.Config.Unmarshal(objType(providerAttrs))
		if err == nil && v.IsKnown() && !v.IsNull() {
			var vals map[string]tftypes.Value
			if v.As(&vals) == nil {
				p.core.configure(vals)
			}
		}
	}
	return &tfprotov5.ConfigureProviderResponse{}, nil
}

func (p *providerV5) StopProvider(ctx context.Context, req *tfprotov5.StopProviderRequest) (*tfprotov5.StopProviderResponse, error) {
	return &tfprotov5.StopProviderResponse{}, nil
}

func (p *providerV5) ValidateResourceTypeConfig(ctx context.Context, req *tfprotov5.ValidateResourceTypeConfigRequest) (*tfprotov5.ValidateResourceTypeConfigResponse, error) {
	return &tfprotov5.ValidateResourceTypeConfigResponse{}, nil
}

func (p *providerV5) UpgradeResourceState(ctx context.Context, req *tfprotov5.UpgradeResourceStateRequest) (*tfprotov5.UpgradeResourceStateResponse, error) {
	return &tfprotov5.UpgradeResourceStateResponse{}, nil
}

func (p *providerV5) UpgradeResourceIdentity(ctx context.Context, req *tfprotov5.UpgradeResourceIdentityRequest) (*tfprotov5.UpgradeResourceIdentityResponse, error) {
	return &tfprotov5.UpgradeResourceIdentityResponse{}, nil
}

func (p *providerV5) ReadResource(ctx context.Context, req *tfprotov5.ReadResourceRequest) (*tfprotov5.ReadResourceResponse, error) {
	spec := supportedResources[req.TypeName]
	cur, err := req.CurrentState.Unmarshal(objType(spec.attrs))
	if err != nil {
		return nil, err
	}
	newVal, priv, newID, err := p.core.read(req.TypeName, cur)
	if err != nil {
		return nil, err
	}
	dv, err := tfprotov5.NewDynamicValue(objType(spec.attrs), newVal)
	if err != nil {
		return nil, err
	}
	resp := &tfprotov5.ReadResourceResponse{NewState: &dv, Private: priv}
	if spec.hasIdentity && newID.IsKnown() && !newID.IsNull() {
		idDv, _ := tfprotov5.NewDynamicValue(identityObjType(spec), newID)
		resp.NewIdentity = &tfprotov5.ResourceIdentityData{IdentityData: &idDv}
	}
	return resp, nil
}

func (p *providerV5) PlanResourceChange(ctx context.Context, req *tfprotov5.PlanResourceChangeRequest) (*tfprotov5.PlanResourceChangeResponse, error) {
	spec := supportedResources[req.TypeName]
	ot := objType(spec.attrs)
	prior, err := req.PriorState.Unmarshal(ot)
	if err != nil {
		return nil, err
	}
	prop, err := req.ProposedNewState.Unmarshal(ot)
	if err != nil {
		return nil, err
	}
	planned, replaceAttrs, plannedID, err := p.core.plan(req.TypeName, prior, prop)
	if err != nil {
		return nil, err
	}
	dv, err := tfprotov5.NewDynamicValue(ot, planned)
	if err != nil {
		return nil, err
	}
	var reqReplace []*tftypes.AttributePath
	for _, a := range replaceAttrs {
		reqReplace = append(reqReplace, tftypes.NewAttributePath().WithAttributeName(a))
	}
	resp := &tfprotov5.PlanResourceChangeResponse{
		PlannedState:    &dv,
		RequiresReplace: reqReplace,
		PlannedPrivate:  req.PriorPrivate,
	}
	if spec.hasIdentity && plannedID.IsKnown() && !plannedID.IsNull() {
		idDv, _ := tfprotov5.NewDynamicValue(identityObjType(spec), plannedID)
		resp.PlannedIdentity = &tfprotov5.ResourceIdentityData{IdentityData: &idDv}
	}
	return resp, nil
}

func (p *providerV5) ApplyResourceChange(ctx context.Context, req *tfprotov5.ApplyResourceChangeRequest) (*tfprotov5.ApplyResourceChangeResponse, error) {
	spec := supportedResources[req.TypeName]
	ot := objType(spec.attrs)
	prior, err := req.PriorState.Unmarshal(ot)
	if err != nil {
		return nil, err
	}
	planned, err := req.PlannedState.Unmarshal(ot)
	if err != nil {
		return nil, err
	}
	newVal, priv, newID, err := p.core.apply(req.TypeName, prior, planned)
	if err != nil {
		return nil, err
	}
	dv, err := tfprotov5.NewDynamicValue(ot, newVal)
	if err != nil {
		return nil, err
	}
	resp := &tfprotov5.ApplyResourceChangeResponse{NewState: &dv, Private: priv}
	if spec.hasIdentity && newID.IsKnown() && !newID.IsNull() {
		idDv, _ := tfprotov5.NewDynamicValue(identityObjType(spec), newID)
		resp.NewIdentity = &tfprotov5.ResourceIdentityData{IdentityData: &idDv}
	}
	if wantsPartialError(planned) {
		resp.Diagnostics = append(resp.Diagnostics, &tfprotov5.Diagnostic{
			Severity: tfprotov5.DiagnosticSeverityError,
			Summary:  "Simulated partial apply error after resource creation",
		})
	}
	return resp, nil
}

func (p *providerV5) ImportResourceState(ctx context.Context, req *tfprotov5.ImportResourceStateRequest) (*tfprotov5.ImportResourceStateResponse, error) {
	return &tfprotov5.ImportResourceStateResponse{}, nil
}

func (p *providerV5) MoveResourceState(ctx context.Context, req *tfprotov5.MoveResourceStateRequest) (*tfprotov5.MoveResourceStateResponse, error) {
	return &tfprotov5.MoveResourceStateResponse{}, nil
}

func (p *providerV5) GenerateResourceConfig(ctx context.Context, req *tfprotov5.GenerateResourceConfigRequest) (*tfprotov5.GenerateResourceConfigResponse, error) {
	return &tfprotov5.GenerateResourceConfigResponse{}, nil
}

func (p *providerV5) ValidateDataSourceConfig(ctx context.Context, req *tfprotov5.ValidateDataSourceConfigRequest) (*tfprotov5.ValidateDataSourceConfigResponse, error) {
	return &tfprotov5.ValidateDataSourceConfigResponse{}, nil
}

func (p *providerV5) ReadDataSource(ctx context.Context, req *tfprotov5.ReadDataSourceRequest) (*tfprotov5.ReadDataSourceResponse, error) {
	attrs, err := dataAttrsForType(req.TypeName)
	if err != nil {
		return nil, err
	}
	var cfg tftypes.Value
	if req.Config != nil {
		cfg, err = req.Config.Unmarshal(objType(attrs))
		if err != nil {
			return nil, err
		}
	}
	val, ty, err := p.core.readData(req.TypeName, cfg)
	if err != nil {
		return nil, err
	}
	dv, err := tfprotov5.NewDynamicValue(ty, val)
	if err != nil {
		return nil, err
	}
	return &tfprotov5.ReadDataSourceResponse{State: &dv}, nil
}

func (p *providerV5) CallFunction(ctx context.Context, req *tfprotov5.CallFunctionRequest) (*tfprotov5.CallFunctionResponse, error) {
	specs := v5FunctionSpecs()
	spec, ok := specs[req.Name]
	if !ok {
		return &tfprotov5.CallFunctionResponse{
			Error: &tfprotov5.FunctionError{Text: fmt.Sprintf("unknown function %q", req.Name)},
		}, nil
	}
	args := make([]tftypes.Value, len(req.Arguments))
	for i, dv := range req.Arguments {
		var pt tftypes.Type = tftypes.DynamicPseudoType
		if i < len(spec.Parameters) {
			pt = spec.Parameters[i].Type
		}
		v, err := dv.Unmarshal(pt)
		if err != nil {
			return &tfprotov5.CallFunctionResponse{Error: &tfprotov5.FunctionError{Text: err.Error()}}, nil
		}
		args[i] = v
	}
	resVal, resTy, err := p.core.callFunction(req.Name, args)
	if err != nil {
		return &tfprotov5.CallFunctionResponse{Error: &tfprotov5.FunctionError{Text: err.Error()}}, nil
	}
	dv, err := tfprotov5.NewDynamicValue(resTy, resVal)
	if err != nil {
		return nil, err
	}
	return &tfprotov5.CallFunctionResponse{Result: &dv}, nil
}

func (p *providerV5) GetFunctions(ctx context.Context, req *tfprotov5.GetFunctionsRequest) (*tfprotov5.GetFunctionsResponse, error) {
	return &tfprotov5.GetFunctionsResponse{Functions: v5FunctionSpecs()}, nil
}

func (p *providerV5) ValidateEphemeralResourceConfig(ctx context.Context, req *tfprotov5.ValidateEphemeralResourceConfigRequest) (*tfprotov5.ValidateEphemeralResourceConfigResponse, error) {
	return &tfprotov5.ValidateEphemeralResourceConfigResponse{}, nil
}

func (p *providerV5) OpenEphemeralResource(ctx context.Context, req *tfprotov5.OpenEphemeralResourceRequest) (*tfprotov5.OpenEphemeralResourceResponse, error) {
	var cfg tftypes.Value
	var err error
	if req.Config != nil {
		cfg, err = req.Config.Unmarshal(objType(ephemeralTokenAttrs))
		if err != nil {
			return nil, err
		}
	}
	val, ty, priv, err := p.core.openEphemeral(req.TypeName, cfg)
	if err != nil {
		return nil, err
	}
	dv, err := tfprotov5.NewDynamicValue(ty, val)
	if err != nil {
		return nil, err
	}
	return &tfprotov5.OpenEphemeralResourceResponse{
		Result:  &dv,
		Private: priv,
	}, nil
}

func (p *providerV5) RenewEphemeralResource(ctx context.Context, req *tfprotov5.RenewEphemeralResourceRequest) (*tfprotov5.RenewEphemeralResourceResponse, error) {
	return &tfprotov5.RenewEphemeralResourceResponse{}, nil
}

func (p *providerV5) CloseEphemeralResource(ctx context.Context, req *tfprotov5.CloseEphemeralResourceRequest) (*tfprotov5.CloseEphemeralResourceResponse, error) {
	return &tfprotov5.CloseEphemeralResourceResponse{}, nil
}

func main() {
	proto := flag.Int("protocol", 6, "Terraform plugin protocol version (5 or 6)")
	flag.Parse()

	if envProto := os.Getenv("TESTPROVIDER_PROTOCOL"); envProto != "" {
		if v, err := strconv.Atoi(envProto); err == nil {
			*proto = v
		}
	}

	core := newCoreBackend()
	if *proto == 5 {
		if err := tf5server.Serve("registry.opentofu.org/substate/testaws", func() tfprotov5.ProviderServer {
			return &providerV5{core: core}
		}); err != nil {
			fmt.Fprintf(os.Stderr, "tf5server error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if err := tf6server.Serve("registry.opentofu.org/substate/testaws", func() tfprotov6.ProviderServer {
		return &providerV6{core: core}
	}); err != nil {
		fmt.Fprintf(os.Stderr, "tf6server error: %v\n", err)
		os.Exit(1)
	}
}
