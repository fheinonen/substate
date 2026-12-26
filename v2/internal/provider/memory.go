package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
)

type memSpec struct {
	schema    ResourceSchema
	idAttr    string
	idPrefix  string
	arnPrefix string
}

// MemoryManager is a fast, thread-safe, in-memory Provider Manager with realistic
// cloud schemas (sensitive attributes, ForceNew fields, computed IDs/ARNs) used for
// local agent sandboxes, simulations, and race-tested verification suites.
type MemoryManager struct {
	mu      sync.RWMutex
	specs   map[string]memSpec
	cloud   map[string]map[string]any // key = providerKey + ":" + typeName + ":" + id
	reads   int64
	plans   int64
	applies int64
}

func NewMemoryManager() *MemoryManager {
	m := &MemoryManager{
		specs: defaultMemSpecs(),
		cloud: make(map[string]map[string]any),
	}
	return m
}

func defaultMemSpecs() map[string]memSpec {
	makeSpec := func(typeName, idAttr, idPrefix, arnPrefix string, attrs []AttrSchema) memSpec {
		am := make(map[string]AttrSchema, len(attrs))
		var sens, fnew, req []string
		for _, a := range attrs {
			am[a.Name] = a
			if a.Sensitive {
				sens = append(sens, a.Name)
			}
			if a.ForceNew {
				fnew = append(fnew, a.Name)
			}
			if a.Required {
				req = append(req, a.Name)
			}
		}
		sort.Strings(sens)
		sort.Strings(fnew)
		sort.Strings(req)
		return memSpec{
			idAttr:    idAttr,
			idPrefix:  idPrefix,
			arnPrefix: arnPrefix,
			schema: ResourceSchema{
				TypeName:   typeName,
				Version:    1,
				Attributes: am,
				Sensitive:  sens,
				ForceNew:   fnew,
				Required:   req,
			},
		}
	}

	return map[string]memSpec{
		"aws_vpc": makeSpec("aws_vpc", "cidr_block", "vpc-", "arn:aws:ec2:eu-north-1:111122223333:vpc/", []AttrSchema{
			{Name: "id", Type: "string", Computed: true},
			{Name: "arn", Type: "string", Computed: true},
			{Name: "cidr_block", Type: "string", Required: true, ForceNew: true, Description: "IPv4 CIDR block for the VPC"},
			{Name: "enable_dns_hostnames", Type: "bool", Optional: true},
			{Name: "enable_dns_support", Type: "bool", Optional: true},
			{Name: "region", Type: "string", Optional: true, Computed: true, ForceNew: true},
			{Name: "tags", Type: "map(string)", Optional: true},
		}),
		"aws_subnet": makeSpec("aws_subnet", "cidr_block", "subnet-", "arn:aws:ec2:eu-north-1:111122223333:subnet/", []AttrSchema{
			{Name: "id", Type: "string", Computed: true},
			{Name: "arn", Type: "string", Computed: true},
			{Name: "vpc_id", Type: "string", Required: true, ForceNew: true, Description: "VPC ID"},
			{Name: "cidr_block", Type: "string", Required: true, ForceNew: true},
			{Name: "availability_zone", Type: "string", Optional: true, Computed: true, ForceNew: true},
			{Name: "map_public_ip_on_launch", Type: "bool", Optional: true},
			{Name: "region", Type: "string", Optional: true, Computed: true, ForceNew: true},
			{Name: "tags", Type: "map(string)", Optional: true},
		}),
		"aws_s3_bucket": makeSpec("aws_s3_bucket", "bucket", "", "arn:aws:s3:::", []AttrSchema{
			{Name: "id", Type: "string", Computed: true},
			{Name: "arn", Type: "string", Computed: true},
			{Name: "bucket", Type: "string", Required: true, ForceNew: true, Description: "Globally unique bucket name"},
			{Name: "acl", Type: "string", Optional: true, Description: "Bucket ACL (private, public-read)"},
			{Name: "public_access_block", Type: "bool", Optional: true},
			{Name: "secret_token", Type: "string", Optional: true, Sensitive: true},
			{Name: "region", Type: "string", Optional: true, Computed: true, ForceNew: true},
			{Name: "tags", Type: "map(string)", Optional: true},
		}),
		"aws_db_instance": makeSpec("aws_db_instance", "identifier", "", "arn:aws:rds:eu-north-1:111122223333:db:", []AttrSchema{
			{Name: "id", Type: "string", Computed: true},
			{Name: "arn", Type: "string", Computed: true},
			{Name: "identifier", Type: "string", Required: true, ForceNew: true},
			{Name: "engine", Type: "string", Required: true, ForceNew: true},
			{Name: "instance_class", Type: "string", Required: true},
			{Name: "password", Type: "string", Optional: true, Sensitive: true},
			{Name: "subnet_id", Type: "string", Optional: true, ForceNew: true},
			{Name: "publicly_accessible", Type: "bool", Optional: true},
			{Name: "tags", Type: "map(string)", Optional: true},
		}),
		"aws_security_group": makeSpec("aws_security_group", "name", "sg-", "arn:aws:ec2:eu-north-1:111122223333:security-group/", []AttrSchema{
			{Name: "id", Type: "string", Computed: true},
			{Name: "arn", Type: "string", Computed: true},
			{Name: "name", Type: "string", Required: true, ForceNew: true},
			{Name: "vpc_id", Type: "string", Required: true, ForceNew: true},
			{Name: "ingress_cidr", Type: "string", Optional: true},
			{Name: "ingress_port", Type: "number", Optional: true},
			{Name: "tags", Type: "map(string)", Optional: true},
		}),
		"aws_iam_role": makeSpec("aws_iam_role", "name", "", "arn:aws:iam::111122223333:role/", []AttrSchema{
			{Name: "id", Type: "string", Computed: true},
			{Name: "arn", Type: "string", Computed: true},
			{Name: "name", Type: "string", Required: true, ForceNew: true},
			{Name: "assume_role_policy", Type: "string", Required: true},
			{Name: "tags", Type: "map(string)", Optional: true},
		}),
		"cloudflare_record": makeSpec("cloudflare_record", "name", "rec-", "", []AttrSchema{
			{Name: "id", Type: "string", Computed: true},
			{Name: "zone_id", Type: "string", Required: true, ForceNew: true},
			{Name: "name", Type: "string", Required: true},
			{Name: "type", Type: "string", Required: true},
			{Name: "value", Type: "string", Required: true},
			{Name: "proxied", Type: "bool", Optional: true},
		}),
	}
}

func (m *MemoryManager) Open(_ context.Context, _ OpenConfig) error { return nil }
func (m *MemoryManager) Close(_ context.Context) error              { return nil }

func (m *MemoryManager) Stats() (reads, plans, applies int64) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.reads, m.plans, m.applies
}

// SimulateOutOfBandDrift mutates an object directly in the simulated cloud (bypassing substate).
func (m *MemoryManager) SimulateOutOfBandDrift(providerKey, typeName, id string, mutator func(obj map[string]any)) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := providerKey + ":" + typeName + ":" + id
	obj, ok := m.cloud[key]
	if !ok {
		return false
	}
	mutator(obj)
	return true
}

// SimulateOutOfBandDelete deletes an object directly from the simulated cloud.
func (m *MemoryManager) SimulateOutOfBandDelete(providerKey, typeName, id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := providerKey + ":" + typeName + ":" + id
	if _, ok := m.cloud[key]; !ok {
		return false
	}
	delete(m.cloud, key)
	return true
}

func (m *MemoryManager) ListTypes(_ context.Context, _ string) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.specs))
	for k := range m.specs {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func (m *MemoryManager) DescribeSchema(_ context.Context, providerKey, typeName string) (*ResourceSchema, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sp, ok := m.specs[typeName]
	if !ok {
		return nil, fmt.Errorf("unknown resource type %q", typeName)
	}
	cp := sp.schema
	cp.ProviderKey = providerKey
	return &cp, nil
}

func (m *MemoryManager) ValidateConfig(ctx context.Context, providerKey, typeName string, cfg map[string]any) (*ValidationResult, error) {
	sc, err := m.DescribeSchema(ctx, providerKey, typeName)
	if err != nil {
		return nil, err
	}
	return ValidateAgainstSchema(sc, cfg), nil
}

func (m *MemoryManager) Read(_ context.Context, req ReadRequest) (*ReadResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reads++
	id, _ := req.CurrentState["id"].(string)
	if id == "" {
		return &ReadResponse{NewState: nil}, nil
	}
	key := req.ProviderKey + ":" + req.TypeName + ":" + id
	obj, ok := m.cloud[key]
	if !ok {
		return &ReadResponse{NewState: nil}, nil
	}
	return &ReadResponse{
		NewState: DeepCloneMap(obj),
		Private:  req.Private,
		NewIdentity: map[string]any{
			"id": id,
		},
	}, nil
}

func (m *MemoryManager) Plan(_ context.Context, req PlanRequest) (*PlanResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.plans++

	sp, ok := m.specs[req.TypeName]
	if !ok {
		return nil, fmt.Errorf("unknown resource type %q", req.TypeName)
	}
	if req.Config == nil {
		// Delete plan
		return &PlanResponse{
			PlannedState:   nil,
			SensitiveAttrs: append([]string(nil), sp.schema.Sensitive...),
			SchemaVersion:  sp.schema.Version,
		}, nil
	}

	planned := make(map[string]any)
	// Seed computed attributes from prior state if present.
	if req.PriorState != nil {
		for k, v := range req.PriorState {
			if attr, exists := sp.schema.Attributes[k]; exists && attr.Computed && !attr.Optional && !attr.Required {
				planned[k] = v
			}
		}
	}
	for k, v := range req.Config {
		planned[k] = v
	}

	var requiresReplace []string
	if req.PriorState != nil {
		for _, fnAttr := range sp.schema.ForceNew {
			pv := req.PriorState[fnAttr]
			nv := planned[fnAttr]
			if pv != nil && nv != nil && fmt.Sprintf("%v", pv) != fmt.Sprintf("%v", nv) {
				requiresReplace = append(requiresReplace, fnAttr)
			}
		}
		sort.Strings(requiresReplace)
	}

	// Mark computed ID/ARN as unknown on create or replace.
	if req.PriorState == nil || len(requiresReplace) > 0 {
		planned["id"] = map[string]any{UnknownSentinelKey: true}
		if _, hasArn := sp.schema.Attributes["arn"]; hasArn {
			planned["arn"] = map[string]any{UnknownSentinelKey: true}
		}
	}

	return &PlanResponse{
		PlannedState:    planned,
		RequiresReplace: requiresReplace,
		SensitiveAttrs:  append([]string(nil), sp.schema.Sensitive...),
		PlannedPrivate:  req.PriorPrivate,
		PlannedIdentity: req.PriorIdentity,
		SchemaVersion:   sp.schema.Version,
	}, nil
}

func (m *MemoryManager) Apply(_ context.Context, req ApplyRequest) (*ApplyResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applies++

	sp, ok := m.specs[req.TypeName]
	if !ok {
		return nil, fmt.Errorf("unknown resource type %q", req.TypeName)
	}
	// DELETE
	if req.PlannedState == nil {
		if req.PriorState != nil {
			if id, _ := req.PriorState["id"].(string); id != "" {
				delete(m.cloud, req.ProviderKey+":"+req.TypeName+":"+id)
			}
		}
		return &ApplyResponse{NewState: nil}, nil
	}

	obj := DeepCloneMap(req.PlannedState)
	if obj == nil {
		obj = make(map[string]any)
	}
	id, _ := obj["id"].(string)
	if id == "" || isPlaceholderVal(obj["id"]) {
		seed := fmt.Sprintf("%s:%s:%v", req.ProviderKey, req.TypeName, obj[sp.idAttr])
		if sp.idPrefix == "" {
			if s, ok := obj[sp.idAttr].(string); ok && s != "" {
				id = s
			}
		}
		if id == "" {
			sum := sha256.Sum256([]byte(seed))
			id = sp.idPrefix + hex.EncodeToString(sum[:6])
		}
		obj["id"] = id
	}
	if _, hasArn := sp.schema.Attributes["arn"]; hasArn {
		if arn, _ := obj["arn"].(string); arn == "" || isPlaceholderVal(obj["arn"]) {
			obj["arn"] = sp.arnPrefix + id
		}
	}

	key := req.ProviderKey + ":" + req.TypeName + ":" + id
	m.cloud[key] = DeepCloneMap(obj)
	return &ApplyResponse{
		NewState:    obj,
		Private:     req.PlannedPrivate,
		NewIdentity: map[string]any{"id": id},
	}, nil
}
