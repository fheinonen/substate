package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/fheinonen/substate/tfshim/internal/tfplugin5"
	"github.com/fheinonen/substate/tfshim/internal/tfplugin6"
	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-plugin"
	"github.com/zclconf/go-cty/cty"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/status"
)

const (
	tfPluginMagicCookieKey   = "TF_PLUGIN_MAGIC_COOKIE"
	tfPluginMagicCookieValue = "d602bf8f470bc67ca7faa0386276bbdd4330efaf76d1a219cb4d6991ca9872b2"
)

var handshakeConfig = plugin.HandshakeConfig{
	MagicCookieKey:   tfPluginMagicCookieKey,
	MagicCookieValue: tfPluginMagicCookieValue,
}

type grpcProviderPluginV5 struct {
	plugin.NetRPCUnsupportedPlugin
}

func (p *grpcProviderPluginV5) GRPCServer(_ *plugin.GRPCBroker, _ *grpc.Server) error {
	return fmt.Errorf("client-only plugin")
}

func (p *grpcProviderPluginV5) GRPCClient(_ context.Context, _ *plugin.GRPCBroker, cc *grpc.ClientConn) (any, error) {
	return tfplugin5.NewProviderClient(cc), nil
}

type grpcProviderPluginV6 struct {
	plugin.NetRPCUnsupportedPlugin
}

func (p *grpcProviderPluginV6) GRPCServer(_ *plugin.GRPCBroker, _ *grpc.Server) error {
	return fmt.Errorf("client-only plugin")
}

func (p *grpcProviderPluginV6) GRPCClient(_ context.Context, _ *plugin.GRPCBroker, cc *grpc.ClientConn) (any, error) {
	return tfplugin6.NewProviderClient(cc), nil
}

type Diagnostic struct {
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	Detail    string `json:"detail,omitempty"`
	Attribute string `json:"attribute,omitempty"`
}

type UnifiedFunction struct {
	ParamTypes   []ctyTypeAlias
	VariadicType *ctyTypeAlias
	ReturnType   ctyTypeAlias
}

type ProviderInstance struct {
	Key             string
	ProtocolVersion int
	binaryPath      string
	schemaOnly      bool
	client          *plugin.Client
	conn            *grpc.ClientConn
	v5              tfplugin5.ProviderClient
	v6              tfplugin6.ProviderClient

	providerSchema   *UnifiedSchema
	resourceSchemas  map[string]*UnifiedSchema
	dataSchemas      map[string]*UnifiedSchema
	ephemeralSchemas map[string]*UnifiedSchema
	identitySchemas  map[string]*UnifiedSchema
	functionSchemas  map[string]*UnifiedFunction

	inFlight atomic.Int64
	lastUsed atomic.Int64
	draining atomic.Bool
}

func (inst *ProviderInstance) isAlive() bool {
	if inst == nil || inst.draining.Load() {
		return false
	}
	if inst.client != nil && inst.client.Exited() {
		return false
	}
	// plugin.Client.Kill() closes the gRPC ClientConn immediately, then waits for
	// the plugin process to exit. Exited() stays false during that window, but
	// new RPCs fail with Canceled / "client connection is closing".
	if inst.conn != nil && inst.conn.GetState() == connectivity.Shutdown {
		return false
	}
	return true
}

type openCall struct {
	done chan struct{}
	res  *OpenResult
	err  error
}

type ProviderPool struct {
	mu          sync.RWMutex
	instances   map[string]*ProviderInstance
	opening     map[string]*openCall
	savedParams map[string]OpenParams
	maxOpen     int // 0 = unlimited; >0 enforces LRU eviction of idle providers
	evictions   atomic.Int64
	logger      hclog.Logger
}

func NewProviderPool() *ProviderPool {
	maxOpen := 0
	if raw := os.Getenv("SUBSTATE_MAX_OPEN_PROVIDERS"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			maxOpen = v
		}
	}
	return &ProviderPool{
		instances:   make(map[string]*ProviderInstance),
		opening:     make(map[string]*openCall),
		savedParams: make(map[string]OpenParams),
		maxOpen:     maxOpen,
		logger: hclog.New(&hclog.LoggerOptions{
			Name:   "tfshim",
			Output: os.Stderr,
			Level:  hclog.Error,
		}),
	}
}

type OpenParams struct {
	ProviderKey string            `json:"provider_key"`
	BinaryPath  string            `json:"binary_path"`
	Args        []string          `json:"args,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	Config      map[string]any    `json:"config,omitempty"`
	SchemaOnly  bool              `json:"schema_only,omitempty"`
}

type OpenResult struct {
	ProviderKey     string       `json:"provider_key"`
	ProtocolVersion int          `json:"protocol_version"`
	Resources       []string     `json:"resources"`
	DataSources     []string     `json:"data_sources"`
	Diagnostics     []Diagnostic `json:"diagnostics,omitempty"`
}

func (p *ProviderPool) Open(ctx context.Context, params OpenParams) (res *OpenResult, retErr error) {
	if params.ProviderKey == "" {
		return nil, fmt.Errorf("provider_key is required")
	}
	if params.BinaryPath == "" {
		return nil, fmt.Errorf("binary_path is required")
	}

	// Per-key singleflight + liveness check: concurrent Open calls for the same provider_key
	// share one spawn instead of racing and killing each other's provider processes.
	var call *openCall
	for {
		p.mu.Lock()
		if existing, ok := p.instances[params.ProviderKey]; ok {
			if !existing.isAlive() {
				delete(p.instances, params.ProviderKey)
				go stopInstance(context.Background(), existing, true)
			} else if existing.binaryPath == params.BinaryPath && (!existing.schemaOnly || params.SchemaOnly) {
				existing.lastUsed.Store(time.Now().UnixNano())
				reuse := &OpenResult{
					ProviderKey:     existing.Key,
					ProtocolVersion: existing.ProtocolVersion,
					Resources:       sortedKeys(existing.resourceSchemas),
					DataSources:     sortedKeys(existing.dataSchemas),
				}
				p.mu.Unlock()
				return reuse, nil
			}
		}
		if inflight, waiting := p.opening[params.ProviderKey]; waiting {
			p.mu.Unlock()
			select {
			case <-inflight.done:
				if inflight.err != nil {
					return nil, inflight.err
				}
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		call = &openCall{done: make(chan struct{})}
		p.opening[params.ProviderKey] = call
		p.mu.Unlock()
		break
	}

	defer func() {
		call.res = res
		call.err = retErr
		p.mu.Lock()
		if p.opening[params.ProviderKey] == call {
			delete(p.opening, params.ProviderKey)
		}
		p.mu.Unlock()
		close(call.done)
	}()

	p.evictIdleLRUIfNeeded(ctx, params.ProviderKey)

	cmd := exec.Command(params.BinaryPath, params.Args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Env = os.Environ()
	for k, v := range params.Env {
		cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%s", k, v))
	}

	client := plugin.NewClient(&plugin.ClientConfig{
		HandshakeConfig: handshakeConfig,
		VersionedPlugins: map[int]plugin.PluginSet{
			5: {"provider": &grpcProviderPluginV5{}},
			6: {"provider": &grpcProviderPluginV6{}},
		},
		Cmd:              cmd,
		AllowedProtocols: []plugin.Protocol{plugin.ProtocolGRPC},
		AutoMTLS:         true,
		Logger:           p.logger,
		SyncStderr:       os.Stderr,
	})

	rpcClient, err := client.Client()
	if err != nil {
		client.Kill()
		return nil, fmt.Errorf("failed to start provider %q: %w", params.BinaryPath, err)
	}

	raw, err := rpcClient.Dispense("provider")
	if err != nil {
		client.Kill()
		return nil, fmt.Errorf("failed to dispense provider plugin: %w", err)
	}

	var conn *grpc.ClientConn
	if grpcClient, ok := rpcClient.(*plugin.GRPCClient); ok {
		conn = grpcClient.Conn
	}

	inst := &ProviderInstance{
		Key:              params.ProviderKey,
		ProtocolVersion:  client.NegotiatedVersion(),
		binaryPath:       params.BinaryPath,
		schemaOnly:       params.SchemaOnly,
		client:           client,
		conn:             conn,
		resourceSchemas:  make(map[string]*UnifiedSchema),
		dataSchemas:      make(map[string]*UnifiedSchema),
		ephemeralSchemas: make(map[string]*UnifiedSchema),
		identitySchemas:  make(map[string]*UnifiedSchema),
		functionSchemas:  make(map[string]*UnifiedFunction),
	}
	inst.lastUsed.Store(time.Now().UnixNano())

	var diags []Diagnostic

	switch c := raw.(type) {
	case tfplugin6.ProviderClient:
		inst.ProtocolVersion = 6
		inst.v6 = c
		diags, err = inst.initV6(ctx, params.Config, params.SchemaOnly)
	case tfplugin5.ProviderClient:
		inst.ProtocolVersion = 5
		inst.v5 = c
		diags, err = inst.initV5(ctx, params.Config, params.SchemaOnly)
	default:
		client.Kill()
		return nil, fmt.Errorf("unexpected provider client type %T", raw)
	}
	if err != nil {
		client.Kill()
		return nil, err
	}

	var replaced *ProviderInstance
	p.mu.Lock()
	p.savedParams[params.ProviderKey] = params
	if prev, ok := p.instances[params.ProviderKey]; ok {
		prev.draining.Store(true)
		replaced = prev
	}
	p.instances[params.ProviderKey] = inst
	if p.opening[params.ProviderKey] == call {
		delete(p.opening, params.ProviderKey)
	}
	p.mu.Unlock()

	if replaced != nil {
		// Drain all active in-flight RPCs (including long-running ResourceApply calls) before stopping.
		go stopInstance(context.Background(), replaced, false)
	}

	// Re-enforce maxOpen after insert so concurrent cold-start opens across distinct keys
	// immediately converge to <= maxOpen idle instances.
	p.evictIdleLRUIfNeeded(ctx, params.ProviderKey)

	return &OpenResult{
		ProviderKey:     inst.Key,
		ProtocolVersion: inst.ProtocolVersion,
		Resources:       sortedKeys(inst.resourceSchemas),
		DataSources:     sortedKeys(inst.dataSchemas),
		Diagnostics:     diags,
	}, nil
}

func (p *ProviderPool) evictIdleLRUIfNeeded(ctx context.Context, protectKey string) {
	p.mu.Lock()
	var victims []*ProviderInstance
	// Always reap any exited/dead provider instances first.
	for k, inst := range p.instances {
		if !inst.isAlive() {
			inst.draining.Store(true)
			delete(p.instances, k)
			victims = append(victims, inst)
		}
	}
	if p.maxOpen > 0 {
		// Account for both currently open instances AND concurrent distinct-key opens in flight
		// (`len(p.opening)` already includes the caller's slot before insert) so we stay within maxOpen.
		for len(p.instances)+len(p.opening) > p.maxOpen {
			var oldestKey string
			var oldestInst *ProviderInstance
			var oldestTs int64 = 1<<63 - 1
			for k, inst := range p.instances {
				if k == protectKey || inst.inFlight.Load() > 0 {
					continue
				}
				ts := inst.lastUsed.Load()
				if ts < oldestTs {
					oldestTs = ts
					oldestKey = k
					oldestInst = inst
				}
			}
			if oldestInst == nil {
				break // all other open providers are actively serving RPCs
			}
			oldestInst.draining.Store(true)
			delete(p.instances, oldestKey)
			victims = append(victims, oldestInst)
		}
	}
	p.mu.Unlock()

	for _, v := range victims {
		p.evictions.Add(1)
		stopInstance(ctx, v, true)
	}
}

func (inst *ProviderInstance) initV5(ctx context.Context, cfg map[string]any, schemaOnly bool) ([]Diagnostic, error) {
	schemaResp, err := inst.v5.GetSchema(ctx, &tfplugin5.GetProviderSchema_Request{})
	if err != nil {
		return nil, fmt.Errorf("v5 GetSchema: %w", err)
	}
	diags := convertDiagsV5(schemaResp.Diagnostics)
	if hasErrorDiag(diags) {
		return diags, fmt.Errorf("v5 GetProviderSchema diagnostic error: %s", firstErrorDiag(diags))
	}

	inst.providerSchema, err = schemaFromV5(schemaResp.Provider)
	if err != nil {
		return nil, err
	}
	for name, s := range schemaResp.ResourceSchemas {
		us, err := schemaFromV5(s)
		if err != nil {
			return nil, fmt.Errorf("v5 resource schema %q: %w", name, err)
		}
		inst.resourceSchemas[name] = us
	}
	for name, s := range schemaResp.DataSourceSchemas {
		us, err := schemaFromV5(s)
		if err != nil {
			return nil, fmt.Errorf("v5 data schema %q: %w", name, err)
		}
		inst.dataSchemas[name] = us
	}
	for name, s := range schemaResp.EphemeralResourceSchemas {
		us, err := schemaFromV5(s)
		if err != nil {
			return nil, fmt.Errorf("v5 ephemeral schema %q: %w", name, err)
		}
		inst.ephemeralSchemas[name] = us
	}
	for name, fn := range schemaResp.Functions {
		if uf, err := functionFromV5(fn); err == nil && uf != nil {
			inst.functionSchemas[name] = uf
		}
	}
	if len(inst.functionSchemas) == 0 {
		if fResp, ferr := inst.v5.GetFunctions(ctx, &tfplugin5.GetFunctions_Request{}); ferr == nil && fResp != nil {
			for name, fn := range fResp.Functions {
				if uf, err := functionFromV5(fn); err == nil && uf != nil {
					inst.functionSchemas[name] = uf
				}
			}
		}
	}

	// Optional identity schemas (supported in terraform-plugin-go v0.31.0 / protocol 5.8+).
	idResp, err := inst.v5.GetResourceIdentitySchemas(ctx, &tfplugin5.GetResourceIdentitySchemas_Request{})
	if err == nil && idResp != nil {
		for name, is := range idResp.IdentitySchemas {
			if us, err := identitySchemaFromV5(is); err == nil && us != nil {
				inst.identitySchemas[name] = us
			}
		}
	} else if err != nil && status.Code(err) != codes.Unimplemented {
		// Non-fatal if older provider returns error on identity schemas.
	}

	if schemaOnly {
		return diags, nil
	}

	if cfg == nil {
		cfg = map[string]any{}
	}
	cfgBytes, err := EncodeBlockMsgPack(cfg, inst.providerSchema)
	if err != nil {
		return nil, fmt.Errorf("v5 encode provider config: %w", err)
	}
	prepResp, err := inst.v5.PrepareProviderConfig(ctx, &tfplugin5.PrepareProviderConfig_Request{
		Config: &tfplugin5.DynamicValue{Msgpack: cfgBytes},
	})
	if err != nil {
		return nil, fmt.Errorf("v5 PrepareProviderConfig: %w", err)
	}
	diags = append(diags, convertDiagsV5(prepResp.Diagnostics)...)
	if hasErrorDiag(diags) {
		return diags, fmt.Errorf("v5 PrepareProviderConfig error: %s", firstErrorDiag(diags))
	}
	finalCfg := &tfplugin5.DynamicValue{Msgpack: cfgBytes}
	if prepResp.PreparedConfig != nil && len(prepResp.PreparedConfig.Msgpack) > 0 {
		finalCfg = prepResp.PreparedConfig
	}

	confResp, err := inst.v5.Configure(ctx, &tfplugin5.Configure_Request{
		TerraformVersion: "1.12.0-substate",
		Config:           finalCfg,
	})
	if err != nil {
		return nil, fmt.Errorf("v5 Configure: %w", err)
	}
	diags = append(diags, convertDiagsV5(confResp.Diagnostics)...)
	if hasErrorDiag(diags) {
		return diags, fmt.Errorf("v5 Configure error: %s", firstErrorDiag(diags))
	}
	return diags, nil
}

func (inst *ProviderInstance) initV6(ctx context.Context, cfg map[string]any, schemaOnly bool) ([]Diagnostic, error) {
	schemaResp, err := inst.v6.GetProviderSchema(ctx, &tfplugin6.GetProviderSchema_Request{})
	if err != nil {
		return nil, fmt.Errorf("v6 GetProviderSchema: %w", err)
	}
	diags := convertDiagsV6(schemaResp.Diagnostics)
	if hasErrorDiag(diags) {
		return diags, fmt.Errorf("v6 GetProviderSchema diagnostic error: %s", firstErrorDiag(diags))
	}

	inst.providerSchema, err = schemaFromV6(schemaResp.Provider)
	if err != nil {
		return nil, err
	}
	for name, s := range schemaResp.ResourceSchemas {
		us, err := schemaFromV6(s)
		if err != nil {
			return nil, fmt.Errorf("v6 resource schema %q: %w", name, err)
		}
		inst.resourceSchemas[name] = us
	}
	for name, s := range schemaResp.DataSourceSchemas {
		us, err := schemaFromV6(s)
		if err != nil {
			return nil, fmt.Errorf("v6 data schema %q: %w", name, err)
		}
		inst.dataSchemas[name] = us
	}
	for name, s := range schemaResp.EphemeralResourceSchemas {
		us, err := schemaFromV6(s)
		if err != nil {
			return nil, fmt.Errorf("v6 ephemeral schema %q: %w", name, err)
		}
		inst.ephemeralSchemas[name] = us
	}
	for name, fn := range schemaResp.Functions {
		if uf, err := functionFromV6(fn); err == nil && uf != nil {
			inst.functionSchemas[name] = uf
		}
	}
	if len(inst.functionSchemas) == 0 {
		if fResp, ferr := inst.v6.GetFunctions(ctx, &tfplugin6.GetFunctions_Request{}); ferr == nil && fResp != nil {
			for name, fn := range fResp.Functions {
				if uf, err := functionFromV6(fn); err == nil && uf != nil {
					inst.functionSchemas[name] = uf
				}
			}
		}
	}

	idResp, err := inst.v6.GetResourceIdentitySchemas(ctx, &tfplugin6.GetResourceIdentitySchemas_Request{})
	if err == nil && idResp != nil {
		for name, is := range idResp.IdentitySchemas {
			if us, err := identitySchemaFromV6(is); err == nil && us != nil {
				inst.identitySchemas[name] = us
			}
		}
	} else if err != nil && status.Code(err) != codes.Unimplemented {
		// Non-fatal for older providers without resource identity support.
	}

	if schemaOnly {
		return diags, nil
	}

	if cfg == nil {
		cfg = map[string]any{}
	}
	cfgBytes, err := EncodeBlockMsgPack(cfg, inst.providerSchema)
	if err != nil {
		return nil, fmt.Errorf("v6 encode provider config: %w", err)
	}
	valResp, err := inst.v6.ValidateProviderConfig(ctx, &tfplugin6.ValidateProviderConfig_Request{
		Config: &tfplugin6.DynamicValue{Msgpack: cfgBytes},
	})
	if err != nil {
		return nil, fmt.Errorf("v6 ValidateProviderConfig: %w", err)
	}
	diags = append(diags, convertDiagsV6(valResp.Diagnostics)...)
	if hasErrorDiag(diags) {
		return diags, fmt.Errorf("v6 ValidateProviderConfig error: %s", firstErrorDiag(diags))
	}

	confResp, err := inst.v6.ConfigureProvider(ctx, &tfplugin6.ConfigureProvider_Request{
		TerraformVersion: "1.12.0-substate",
		Config:           &tfplugin6.DynamicValue{Msgpack: cfgBytes},
	})
	if err != nil {
		return nil, fmt.Errorf("v6 ConfigureProvider: %w", err)
	}
	diags = append(diags, convertDiagsV6(confResp.Diagnostics)...)
	if hasErrorDiag(diags) {
		return diags, fmt.Errorf("v6 ConfigureProvider error: %s", firstErrorDiag(diags))
	}
	return diags, nil
}

func (p *ProviderPool) acquire(ctx context.Context, key string) (*ProviderInstance, error) {
	for attempt := 0; attempt < 3; attempt++ {
		p.mu.RLock()
		inst, ok := p.instances[key]
		if ok && inst.isAlive() {
			inst.inFlight.Add(1)
			inst.lastUsed.Store(time.Now().UnixNano())
			p.mu.RUnlock()
			return inst, nil
		}
		saved, hasSaved := p.savedParams[key]
		p.mu.RUnlock()

		// If the cached provider process exited unexpectedly, remove it so Open() spawns a clean replacement.
		if ok && !inst.isAlive() {
			p.mu.Lock()
			if cur, exists := p.instances[key]; exists && cur == inst {
				cur.draining.Store(true)
				delete(p.instances, key)
				go stopInstance(context.Background(), cur, true)
			}
			p.mu.Unlock()
		}

		if !hasSaved {
			return nil, fmt.Errorf("provider %q is not open", key)
		}
		if _, err := p.Open(ctx, saved); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("provider %q failed to reopen cleanly", key)
}

// --- resource.read ---

type ResourceReadParams struct {
	ProviderKey     string `json:"provider_key"`
	TypeName        string `json:"type_name"`
	CurrentState    any    `json:"current_state"`
	Private         string `json:"private,omitempty"`
	CurrentIdentity any    `json:"current_identity,omitempty"`
}

type ResourceReadResult struct {
	NewState    any          `json:"new_state"`
	Private     string       `json:"private,omitempty"`
	NewIdentity any          `json:"new_identity,omitempty"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
}

func (p *ProviderPool) ResourceRead(ctx context.Context, params ResourceReadParams) (*ResourceReadResult, error) {
	inst, err := p.acquire(ctx, params.ProviderKey)
	if err != nil {
		return nil, err
	}
	defer inst.inFlight.Add(-1)
	schema, ok := inst.resourceSchemas[params.TypeName]
	if !ok {
		return nil, fmt.Errorf("unknown resource type %q in provider %q", params.TypeName, params.ProviderKey)
	}
	stateBytes, err := EncodeBlockMsgPack(params.CurrentState, schema)
	if err != nil {
		return nil, fmt.Errorf("encode current_state: %w", err)
	}
	privBytes, err := decodeBase64(params.Private)
	if err != nil {
		return nil, fmt.Errorf("decode private: %w", err)
	}
	idSchema := inst.identitySchemas[params.TypeName]
	idBytes, err := encodeOptionalIdentity(params.CurrentIdentity, idSchema)
	if err != nil {
		return nil, fmt.Errorf("encode current_identity: %w", err)
	}

	if inst.ProtocolVersion == 6 {
		req := &tfplugin6.ReadResource_Request{
			TypeName:     params.TypeName,
			CurrentState: &tfplugin6.DynamicValue{Msgpack: stateBytes},
			Private:      privBytes,
		}
		if len(idBytes) > 0 {
			req.CurrentIdentity = &tfplugin6.ResourceIdentityData{
				IdentityData: &tfplugin6.DynamicValue{Msgpack: idBytes},
			}
		}
		resp, err := inst.v6.ReadResource(ctx, req)
		if err != nil {
			return nil, fmt.Errorf("v6 ReadResource: %w", err)
		}
		newState, err := decodeDynamicV6(resp.NewState, schema.Type)
		if err != nil {
			return nil, fmt.Errorf("decode new_state: %w", err)
		}
		newIdentity, err := decodeIdentityV6(resp.NewIdentity, idSchema)
		if err != nil {
			return nil, fmt.Errorf("decode new_identity: %w", err)
		}
		return &ResourceReadResult{
			NewState:    newState,
			Private:     encodeBase64(resp.Private),
			NewIdentity: newIdentity,
			Diagnostics: convertDiagsV6(resp.Diagnostics),
		}, nil
	}

	req := &tfplugin5.ReadResource_Request{
		TypeName:     params.TypeName,
		CurrentState: &tfplugin5.DynamicValue{Msgpack: stateBytes},
		Private:      privBytes,
	}
	if len(idBytes) > 0 {
		req.CurrentIdentity = &tfplugin5.ResourceIdentityData{
			IdentityData: &tfplugin5.DynamicValue{Msgpack: idBytes},
		}
	}
	resp, err := inst.v5.ReadResource(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("v5 ReadResource: %w", err)
	}
	newState, err := decodeDynamicV5(resp.NewState, schema.Type)
	if err != nil {
		return nil, fmt.Errorf("decode new_state: %w", err)
	}
	newIdentity, err := decodeIdentityV5(resp.NewIdentity, idSchema)
	if err != nil {
		return nil, fmt.Errorf("decode new_identity: %w", err)
	}
	return &ResourceReadResult{
		NewState:    newState,
		Private:     encodeBase64(resp.Private),
		NewIdentity: newIdentity,
		Diagnostics: convertDiagsV5(resp.Diagnostics),
	}, nil
}

// --- resource.plan ---

type ResourcePlanParams struct {
	ProviderKey      string `json:"provider_key"`
	TypeName         string `json:"type_name"`
	PriorState       any    `json:"prior_state"`
	ProposedNewState any    `json:"proposed_new_state,omitempty"`
	HasProposed      bool   `json:"has_proposed,omitempty"`
	Config           any    `json:"config"`
	PriorPrivate     string `json:"prior_private,omitempty"`
	PriorIdentity    any    `json:"prior_identity,omitempty"`
}

type ResourcePlanResult struct {
	PlannedState    any          `json:"planned_state"`
	RequiresReplace []string     `json:"requires_replace,omitempty"`
	SensitiveAttrs  []string     `json:"sensitive_attrs,omitempty"`
	PlannedPrivate  string       `json:"planned_private,omitempty"`
	PlannedIdentity any          `json:"planned_identity,omitempty"`
	SchemaVersion   int64        `json:"schema_version"`
	Diagnostics     []Diagnostic `json:"diagnostics,omitempty"`
}

func (p *ProviderPool) ResourcePlan(ctx context.Context, params ResourcePlanParams) (*ResourcePlanResult, error) {
	inst, err := p.acquire(ctx, params.ProviderKey)
	if err != nil {
		return nil, err
	}
	defer inst.inFlight.Add(-1)
	schema, ok := inst.resourceSchemas[params.TypeName]
	if !ok {
		return nil, fmt.Errorf("unknown resource type %q in provider %q", params.TypeName, params.ProviderKey)
	}
	sensitivePaths := collectSensitivePaths(schema.Block)
	proposed := params.ProposedNewState
	if !params.HasProposed && proposed == nil {
		proposed = ComputeProposedNewState(params.PriorState, params.Config, schema)
	}

	priorBytes, err := EncodeBlockMsgPack(params.PriorState, schema)
	if err != nil {
		return nil, fmt.Errorf("encode prior_state: %w", err)
	}
	proposedBytes, err := EncodeBlockMsgPack(proposed, schema)
	if err != nil {
		return nil, fmt.Errorf("encode proposed_new_state: %w", err)
	}
	configBytes, err := EncodeBlockMsgPack(params.Config, schema)
	if err != nil {
		return nil, fmt.Errorf("encode config: %w", err)
	}
	privBytes, err := decodeBase64(params.PriorPrivate)
	if err != nil {
		return nil, fmt.Errorf("decode prior_private: %w", err)
	}
	idSchema := inst.identitySchemas[params.TypeName]
	idBytes, err := encodeOptionalIdentity(params.PriorIdentity, idSchema)
	if err != nil {
		return nil, fmt.Errorf("encode prior_identity: %w", err)
	}

	if inst.ProtocolVersion == 6 {
		req := &tfplugin6.PlanResourceChange_Request{
			TypeName:         params.TypeName,
			PriorState:       &tfplugin6.DynamicValue{Msgpack: priorBytes},
			ProposedNewState: &tfplugin6.DynamicValue{Msgpack: proposedBytes},
			Config:           &tfplugin6.DynamicValue{Msgpack: configBytes},
			PriorPrivate:     privBytes,
		}
		if len(idBytes) > 0 {
			req.PriorIdentity = &tfplugin6.ResourceIdentityData{
				IdentityData: &tfplugin6.DynamicValue{Msgpack: idBytes},
			}
		}
		resp, err := inst.v6.PlanResourceChange(ctx, req)
		if err != nil {
			return nil, fmt.Errorf("v6 PlanResourceChange: %w", err)
		}
		planned, err := decodeDynamicV6(resp.PlannedState, schema.Type)
		if err != nil {
			return nil, fmt.Errorf("decode planned_state: %w", err)
		}
		plannedID, err := decodeIdentityV6(resp.PlannedIdentity, idSchema)
		if err != nil {
			return nil, fmt.Errorf("decode planned_identity: %w", err)
		}
		var replacePaths []string
		for _, ap := range resp.RequiresReplace {
			replacePaths = append(replacePaths, formatAttrPathV6(ap))
		}
		return &ResourcePlanResult{
			PlannedState:    planned,
			RequiresReplace: replacePaths,
			SensitiveAttrs:  sensitivePaths,
			PlannedPrivate:  encodeBase64(resp.PlannedPrivate),
			PlannedIdentity: plannedID,
			SchemaVersion:   schema.Version,
			Diagnostics:     convertDiagsV6(resp.Diagnostics),
		}, nil
	}

	req := &tfplugin5.PlanResourceChange_Request{
		TypeName:         params.TypeName,
		PriorState:       &tfplugin5.DynamicValue{Msgpack: priorBytes},
		ProposedNewState: &tfplugin5.DynamicValue{Msgpack: proposedBytes},
		Config:           &tfplugin5.DynamicValue{Msgpack: configBytes},
		PriorPrivate:     privBytes,
	}
	if len(idBytes) > 0 {
		req.PriorIdentity = &tfplugin5.ResourceIdentityData{
			IdentityData: &tfplugin5.DynamicValue{Msgpack: idBytes},
		}
	}
	resp, err := inst.v5.PlanResourceChange(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("v5 PlanResourceChange: %w", err)
	}
	planned, err := decodeDynamicV5(resp.PlannedState, schema.Type)
	if err != nil {
		return nil, fmt.Errorf("decode planned_state: %w", err)
	}
	plannedID, err := decodeIdentityV5(resp.PlannedIdentity, idSchema)
	if err != nil {
		return nil, fmt.Errorf("decode planned_identity: %w", err)
	}
	var replacePaths []string
	for _, ap := range resp.RequiresReplace {
		replacePaths = append(replacePaths, formatAttrPathV5(ap))
	}
	return &ResourcePlanResult{
		PlannedState:    planned,
		RequiresReplace: replacePaths,
		SensitiveAttrs:  sensitivePaths,
		PlannedPrivate:  encodeBase64(resp.PlannedPrivate),
		PlannedIdentity: plannedID,
		SchemaVersion:   schema.Version,
		Diagnostics:     convertDiagsV5(resp.Diagnostics),
	}, nil
}

// --- resource.apply ---

type ResourceApplyParams struct {
	ProviderKey     string `json:"provider_key"`
	TypeName        string `json:"type_name"`
	PriorState      any    `json:"prior_state"`
	PlannedState    any    `json:"planned_state"`
	Config          any    `json:"config"`
	PlannedPrivate  string `json:"planned_private,omitempty"`
	PlannedIdentity any    `json:"planned_identity,omitempty"`
}

type ResourceApplyResult struct {
	NewState    any          `json:"new_state"`
	Private     string       `json:"private,omitempty"`
	NewIdentity any          `json:"new_identity,omitempty"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
}

func (p *ProviderPool) ResourceApply(ctx context.Context, params ResourceApplyParams) (*ResourceApplyResult, error) {
	inst, err := p.acquire(ctx, params.ProviderKey)
	if err != nil {
		return nil, err
	}
	defer inst.inFlight.Add(-1)
	schema, ok := inst.resourceSchemas[params.TypeName]
	if !ok {
		return nil, fmt.Errorf("unknown resource type %q in provider %q", params.TypeName, params.ProviderKey)
	}
	priorBytes, err := EncodeBlockMsgPack(params.PriorState, schema)
	if err != nil {
		return nil, fmt.Errorf("encode prior_state: %w", err)
	}
	plannedBytes, err := EncodeBlockMsgPack(params.PlannedState, schema)
	if err != nil {
		return nil, fmt.Errorf("encode planned_state: %w", err)
	}
	configBytes, err := EncodeBlockMsgPack(params.Config, schema)
	if err != nil {
		return nil, fmt.Errorf("encode config: %w", err)
	}
	privBytes, err := decodeBase64(params.PlannedPrivate)
	if err != nil {
		return nil, fmt.Errorf("decode planned_private: %w", err)
	}
	idSchema := inst.identitySchemas[params.TypeName]
	idBytes, err := encodeOptionalIdentity(params.PlannedIdentity, idSchema)
	if err != nil {
		return nil, fmt.Errorf("encode planned_identity: %w", err)
	}

	if inst.ProtocolVersion == 6 {
		req := &tfplugin6.ApplyResourceChange_Request{
			TypeName:       params.TypeName,
			PriorState:     &tfplugin6.DynamicValue{Msgpack: priorBytes},
			PlannedState:   &tfplugin6.DynamicValue{Msgpack: plannedBytes},
			Config:         &tfplugin6.DynamicValue{Msgpack: configBytes},
			PlannedPrivate: privBytes,
		}
		if len(idBytes) > 0 {
			req.PlannedIdentity = &tfplugin6.ResourceIdentityData{
				IdentityData: &tfplugin6.DynamicValue{Msgpack: idBytes},
			}
		}
		resp, err := inst.v6.ApplyResourceChange(ctx, req)
		if err != nil {
			return nil, fmt.Errorf("v6 ApplyResourceChange: %w", err)
		}
		newState, err := decodeDynamicV6(resp.NewState, schema.Type)
		if err != nil {
			return nil, fmt.Errorf("decode new_state: %w", err)
		}
		newIdentity, err := decodeIdentityV6(resp.NewIdentity, idSchema)
		if err != nil {
			return nil, fmt.Errorf("decode new_identity: %w", err)
		}
		return &ResourceApplyResult{
			NewState:    newState,
			Private:     encodeBase64(resp.Private),
			NewIdentity: newIdentity,
			Diagnostics: convertDiagsV6(resp.Diagnostics),
		}, nil
	}

	req := &tfplugin5.ApplyResourceChange_Request{
		TypeName:       params.TypeName,
		PriorState:     &tfplugin5.DynamicValue{Msgpack: priorBytes},
		PlannedState:   &tfplugin5.DynamicValue{Msgpack: plannedBytes},
		Config:         &tfplugin5.DynamicValue{Msgpack: configBytes},
		PlannedPrivate: privBytes,
	}
	if len(idBytes) > 0 {
		req.PlannedIdentity = &tfplugin5.ResourceIdentityData{
			IdentityData: &tfplugin5.DynamicValue{Msgpack: idBytes},
		}
	}
	resp, err := inst.v5.ApplyResourceChange(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("v5 ApplyResourceChange: %w", err)
	}
	newState, err := decodeDynamicV5(resp.NewState, schema.Type)
	if err != nil {
		return nil, fmt.Errorf("decode new_state: %w", err)
	}
	newIdentity, err := decodeIdentityV5(resp.NewIdentity, idSchema)
	if err != nil {
		return nil, fmt.Errorf("decode new_identity: %w", err)
	}
	return &ResourceApplyResult{
		NewState:    newState,
		Private:     encodeBase64(resp.Private),
		NewIdentity: newIdentity,
		Diagnostics: convertDiagsV5(resp.Diagnostics),
	}, nil
}

// --- data.read ---

type DataReadParams struct {
	ProviderKey string `json:"provider_key"`
	TypeName    string `json:"type_name"`
	Config      any    `json:"config"`
}

type DataReadResult struct {
	State       any          `json:"state"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
}

func (p *ProviderPool) DataRead(ctx context.Context, params DataReadParams) (*DataReadResult, error) {
	inst, err := p.acquire(ctx, params.ProviderKey)
	if err != nil {
		return nil, err
	}
	defer inst.inFlight.Add(-1)
	schema, ok := inst.dataSchemas[params.TypeName]
	if !ok {
		return nil, fmt.Errorf("unknown data source %q in provider %q", params.TypeName, params.ProviderKey)
	}
	cfgBytes, err := EncodeBlockMsgPack(params.Config, schema)
	if err != nil {
		return nil, fmt.Errorf("encode data config: %w", err)
	}

	if inst.ProtocolVersion == 6 {
		resp, err := inst.v6.ReadDataSource(ctx, &tfplugin6.ReadDataSource_Request{
			TypeName: params.TypeName,
			Config:   &tfplugin6.DynamicValue{Msgpack: cfgBytes},
		})
		if err != nil {
			return nil, fmt.Errorf("v6 ReadDataSource: %w", err)
		}
		state, err := decodeDynamicV6(resp.State, schema.Type)
		if err != nil {
			return nil, fmt.Errorf("decode data state: %w", err)
		}
		return &DataReadResult{
			State:       state,
			Diagnostics: convertDiagsV6(resp.Diagnostics),
		}, nil
	}

	resp, err := inst.v5.ReadDataSource(ctx, &tfplugin5.ReadDataSource_Request{
		TypeName: params.TypeName,
		Config:   &tfplugin5.DynamicValue{Msgpack: cfgBytes},
	})
	if err != nil {
		return nil, fmt.Errorf("v5 ReadDataSource: %w", err)
	}
	state, err := decodeDynamicV5(resp.State, schema.Type)
	if err != nil {
		return nil, fmt.Errorf("decode data state: %w", err)
	}
	return &DataReadResult{
		State:       state,
		Diagnostics: convertDiagsV5(resp.Diagnostics),
	}, nil
}

// --- provider.call_function (provider::<name>::<fn>) ---

func functionFromV5(fn *tfplugin5.Function) (*UnifiedFunction, error) {
	if fn == nil {
		return nil, nil
	}
	uf := &UnifiedFunction{
		ParamTypes: make([]cty.Type, 0, len(fn.Parameters)),
		ReturnType: cty.DynamicPseudoType,
	}
	for _, p := range fn.Parameters {
		ty, err := decodeCtyType(p.Type)
		if err != nil {
			ty = cty.DynamicPseudoType
		}
		uf.ParamTypes = append(uf.ParamTypes, ty)
	}
	if fn.VariadicParameter != nil {
		ty, err := decodeCtyType(fn.VariadicParameter.Type)
		if err != nil {
			ty = cty.DynamicPseudoType
		}
		uf.VariadicType = &ty
	}
	if fn.Return != nil {
		if ty, err := decodeCtyType(fn.Return.Type); err == nil {
			uf.ReturnType = ty
		}
	}
	return uf, nil
}

func functionFromV6(fn *tfplugin6.Function) (*UnifiedFunction, error) {
	if fn == nil {
		return nil, nil
	}
	uf := &UnifiedFunction{
		ParamTypes: make([]cty.Type, 0, len(fn.Parameters)),
		ReturnType: cty.DynamicPseudoType,
	}
	for _, p := range fn.Parameters {
		ty, err := decodeCtyType(p.Type)
		if err != nil {
			ty = cty.DynamicPseudoType
		}
		uf.ParamTypes = append(uf.ParamTypes, ty)
	}
	if fn.VariadicParameter != nil {
		ty, err := decodeCtyType(fn.VariadicParameter.Type)
		if err != nil {
			ty = cty.DynamicPseudoType
		}
		uf.VariadicType = &ty
	}
	if fn.Return != nil {
		if ty, err := decodeCtyType(fn.Return.Type); err == nil {
			uf.ReturnType = ty
		}
	}
	return uf, nil
}

type ProviderCallFunctionParams struct {
	ProviderKey string `json:"provider_key"`
	Name        string `json:"name"`
	Arguments   []any  `json:"arguments"`
}

type ProviderCallFunctionResult struct {
	Result any    `json:"result"`
	Error  string `json:"error,omitempty"`
}

func (p *ProviderPool) CallProviderFunction(ctx context.Context, params ProviderCallFunctionParams) (*ProviderCallFunctionResult, error) {
	inst, err := p.acquire(ctx, params.ProviderKey)
	if err != nil {
		return nil, err
	}
	defer inst.inFlight.Add(-1)

	uf := inst.functionSchemas[params.Name]
	encodeArg := func(i int, raw any) ([]byte, error) {
		ty := cty.DynamicPseudoType
		if uf != nil {
			if i < len(uf.ParamTypes) {
				ty = uf.ParamTypes[i]
			} else if uf.VariadicType != nil {
				ty = cty.List(*uf.VariadicType)
			}
		}
		return EncodeMsgPack(raw, ty)
	}

	// Build argument list, grouping trailing arguments into a list if variadic.
	var encodedArgs [][]byte
	if uf != nil && uf.VariadicType != nil && len(params.Arguments) >= len(uf.ParamTypes) {
		for i := 0; i < len(uf.ParamTypes); i++ {
			b, err := encodeArg(i, params.Arguments[i])
			if err != nil {
				return nil, fmt.Errorf("encode function %s arg %d: %w", params.Name, i, err)
			}
			encodedArgs = append(encodedArgs, b)
		}
		varSlice := params.Arguments[len(uf.ParamTypes):]
		b, err := EncodeMsgPack(varSlice, cty.List(*uf.VariadicType))
		if err != nil {
			return nil, fmt.Errorf("encode function %s variadic arg: %w", params.Name, err)
		}
		encodedArgs = append(encodedArgs, b)
	} else {
		for i, a := range params.Arguments {
			b, err := encodeArg(i, a)
			if err != nil {
				return nil, fmt.Errorf("encode function %s arg %d: %w", params.Name, i, err)
			}
			encodedArgs = append(encodedArgs, b)
		}
	}

	retType := cty.DynamicPseudoType
	if uf != nil {
		retType = uf.ReturnType
	}

	if inst.ProtocolVersion == 6 {
		args6 := make([]*tfplugin6.DynamicValue, len(encodedArgs))
		for i, b := range encodedArgs {
			args6[i] = &tfplugin6.DynamicValue{Msgpack: b}
		}
		resp, err := inst.v6.CallFunction(ctx, &tfplugin6.CallFunction_Request{
			Name:      params.Name,
			Arguments: args6,
		})
		if err != nil {
			return nil, fmt.Errorf("v6 CallFunction %q: %w", params.Name, err)
		}
		if resp.Error != nil && resp.Error.Text != "" {
			return &ProviderCallFunctionResult{Error: resp.Error.Text}, nil
		}
		val, err := decodeDynamicV6(resp.Result, retType)
		if err != nil {
			return nil, fmt.Errorf("decode v6 CallFunction %q result: %w", params.Name, err)
		}
		return &ProviderCallFunctionResult{Result: val}, nil
	}

	args5 := make([]*tfplugin5.DynamicValue, len(encodedArgs))
	for i, b := range encodedArgs {
		args5[i] = &tfplugin5.DynamicValue{Msgpack: b}
	}
	resp, err := inst.v5.CallFunction(ctx, &tfplugin5.CallFunction_Request{
		Name:      params.Name,
		Arguments: args5,
	})
	if err != nil {
		return nil, fmt.Errorf("v5 CallFunction %q: %w", params.Name, err)
	}
	if resp.Error != nil && resp.Error.Text != "" {
		return &ProviderCallFunctionResult{Error: resp.Error.Text}, nil
	}
	val, err := decodeDynamicV5(resp.Result, retType)
	if err != nil {
		return nil, fmt.Errorf("decode v5 CallFunction %q result: %w", params.Name, err)
	}
	return &ProviderCallFunctionResult{Result: val}, nil
}

// --- ephemeral.open & ephemeral.close ---

type EphemeralOpenParams struct {
	ProviderKey string `json:"provider_key"`
	TypeName    string `json:"type_name"`
	Config      any    `json:"config"`
}

type EphemeralOpenResult struct {
	Result      any          `json:"result"`
	Private     string       `json:"private,omitempty"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
}

func (p *ProviderPool) EphemeralOpen(ctx context.Context, params EphemeralOpenParams) (*EphemeralOpenResult, error) {
	inst, err := p.acquire(ctx, params.ProviderKey)
	if err != nil {
		return nil, err
	}
	defer inst.inFlight.Add(-1)

	schema, ok := inst.ephemeralSchemas[params.TypeName]
	if !ok {
		return nil, fmt.Errorf("unknown ephemeral resource %q in provider %q", params.TypeName, params.ProviderKey)
	}
	cfgBytes, err := EncodeBlockMsgPack(params.Config, schema)
	if err != nil {
		return nil, fmt.Errorf("encode ephemeral config: %w", err)
	}

	if inst.ProtocolVersion == 6 {
		resp, err := inst.v6.OpenEphemeralResource(ctx, &tfplugin6.OpenEphemeralResource_Request{
			TypeName: params.TypeName,
			Config:   &tfplugin6.DynamicValue{Msgpack: cfgBytes},
		})
		if err != nil {
			return nil, fmt.Errorf("v6 OpenEphemeralResource: %w", err)
		}
		resVal, err := decodeDynamicV6(resp.Result, schema.Type)
		if err != nil {
			return nil, fmt.Errorf("decode ephemeral result: %w", err)
		}
		return &EphemeralOpenResult{
			Result:      resVal,
			Private:     encodeBase64(resp.Private),
			Diagnostics: convertDiagsV6(resp.Diagnostics),
		}, nil
	}

	resp, err := inst.v5.OpenEphemeralResource(ctx, &tfplugin5.OpenEphemeralResource_Request{
		TypeName: params.TypeName,
		Config:   &tfplugin5.DynamicValue{Msgpack: cfgBytes},
	})
	if err != nil {
		return nil, fmt.Errorf("v5 OpenEphemeralResource: %w", err)
	}
	resVal, err := decodeDynamicV5(resp.Result, schema.Type)
	if err != nil {
		return nil, fmt.Errorf("decode ephemeral result: %w", err)
	}
	return &EphemeralOpenResult{
		Result:      resVal,
		Private:     encodeBase64(resp.Private),
		Diagnostics: convertDiagsV5(resp.Diagnostics),
	}, nil
}

type EphemeralCloseParams struct {
	ProviderKey string `json:"provider_key"`
	TypeName    string `json:"type_name"`
	Private     string `json:"private,omitempty"`
}

type EphemeralCloseResult struct {
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
}

func (p *ProviderPool) EphemeralClose(ctx context.Context, params EphemeralCloseParams) (*EphemeralCloseResult, error) {
	inst, err := p.acquire(ctx, params.ProviderKey)
	if err != nil {
		return nil, err
	}
	defer inst.inFlight.Add(-1)

	privBytes, err := decodeBase64(params.Private)
	if err != nil {
		return nil, fmt.Errorf("decode ephemeral private: %w", err)
	}

	if inst.ProtocolVersion == 6 {
		resp, err := inst.v6.CloseEphemeralResource(ctx, &tfplugin6.CloseEphemeralResource_Request{
			TypeName: params.TypeName,
			Private:  privBytes,
		})
		if err != nil {
			return nil, fmt.Errorf("v6 CloseEphemeralResource: %w", err)
		}
		return &EphemeralCloseResult{Diagnostics: convertDiagsV6(resp.Diagnostics)}, nil
	}

	resp, err := inst.v5.CloseEphemeralResource(ctx, &tfplugin5.CloseEphemeralResource_Request{
		TypeName: params.TypeName,
		Private:  privBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("v5 CloseEphemeralResource: %w", err)
	}
	return &EphemeralCloseResult{Diagnostics: convertDiagsV5(resp.Diagnostics)}, nil
}

// --- provider.close ---

type CloseParams struct {
	ProviderKey string `json:"provider_key"`
}

type CloseResult struct {
	Closed []string `json:"closed"`
}

func (p *ProviderPool) Close(ctx context.Context, params CloseParams) (*CloseResult, error) {
	if params.ProviderKey == "" || params.ProviderKey == "*" {
		keys := p.CloseAll(ctx)
		return &CloseResult{Closed: keys}, nil
	}
	p.mu.Lock()
	inst, ok := p.instances[params.ProviderKey]
	if ok {
		inst.draining.Store(true)
		delete(p.instances, params.ProviderKey)
	}
	p.mu.Unlock()
	if !ok {
		return &CloseResult{Closed: []string{}}, nil
	}
	stopInstance(ctx, inst, false)
	return &CloseResult{Closed: []string{params.ProviderKey}}, nil
}

func (p *ProviderPool) CloseAll(ctx context.Context) []string {
	p.mu.Lock()
	items := make([]*ProviderInstance, 0, len(p.instances))
	keys := make([]string, 0, len(p.instances))
	for k, inst := range p.instances {
		inst.draining.Store(true)
		keys = append(keys, k)
		items = append(items, inst)
	}
	p.instances = make(map[string]*ProviderInstance)
	p.mu.Unlock()
	for _, inst := range items {
		stopInstance(ctx, inst, true)
	}
	return keys
}

func stopInstance(_ context.Context, inst *ProviderInstance, boundedDrain bool) {
	if inst == nil {
		return
	}
	inst.draining.Store(true)
	// Wait for active in-flight RPCs to finish before killing the provider.
	// On live replacement/close (boundedDrain=false), never kill an active ResourceApply mid-flight
	// at an arbitrary 5s cap; on process shutdown (boundedDrain=true), cap drain at 5s.
	if inst.client == nil || !inst.client.Exited() {
		deadline := time.Now().Add(5 * time.Second)
		for inst.inFlight.Load() > 0 {
			if inst.client != nil && inst.client.Exited() {
				break
			}
			if boundedDrain && !time.Now().Before(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if inst.ProtocolVersion == 6 && inst.v6 != nil {
			_, _ = inst.v6.StopProvider(stopCtx, &tfplugin6.StopProvider_Request{})
		} else if inst.v5 != nil {
			_, _ = inst.v5.Stop(stopCtx, &tfplugin5.Stop_Request{})
		}
	}
	if inst.client != nil {
		inst.client.Kill()
	}
}

// --- helpers ---

func decodeBase64(s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

func encodeBase64(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b)
}

func encodeOptionalIdentity(raw any, idSchema *UnifiedSchema) ([]byte, error) {
	if raw == nil || idSchema == nil {
		return nil, nil
	}
	return EncodeMsgPack(raw, idSchema.Type)
}

func decodeDynamicV5(dv *tfplugin5.DynamicValue, ty any) (any, error) {
	if dv == nil || len(dv.Msgpack) == 0 {
		return nil, nil
	}
	return DecodeMsgPack(dv.Msgpack, ty.(ctyTypeAlias))
}

func decodeDynamicV6(dv *tfplugin6.DynamicValue, ty any) (any, error) {
	if dv == nil || len(dv.Msgpack) == 0 {
		return nil, nil
	}
	return DecodeMsgPack(dv.Msgpack, ty.(ctyTypeAlias))
}

func decodeIdentityV5(id *tfplugin5.ResourceIdentityData, idSchema *UnifiedSchema) (any, error) {
	if id == nil || id.IdentityData == nil || len(id.IdentityData.Msgpack) == 0 || idSchema == nil {
		return nil, nil
	}
	return DecodeMsgPack(id.IdentityData.Msgpack, idSchema.Type)
}

func decodeIdentityV6(id *tfplugin6.ResourceIdentityData, idSchema *UnifiedSchema) (any, error) {
	if id == nil || id.IdentityData == nil || len(id.IdentityData.Msgpack) == 0 || idSchema == nil {
		return nil, nil
	}
	return DecodeMsgPack(id.IdentityData.Msgpack, idSchema.Type)
}

func convertDiagsV5(in []*tfplugin5.Diagnostic) []Diagnostic {
	if len(in) == 0 {
		return nil
	}
	out := make([]Diagnostic, 0, len(in))
	for _, d := range in {
		sev := "info"
		switch d.Severity {
		case tfplugin5.Diagnostic_ERROR:
			sev = "error"
		case tfplugin5.Diagnostic_WARNING:
			sev = "warning"
		}
		out = append(out, Diagnostic{
			Severity:  sev,
			Summary:   d.Summary,
			Detail:    d.Detail,
			Attribute: formatAttrPathV5(d.Attribute),
		})
	}
	return out
}

func convertDiagsV6(in []*tfplugin6.Diagnostic) []Diagnostic {
	if len(in) == 0 {
		return nil
	}
	out := make([]Diagnostic, 0, len(in))
	for _, d := range in {
		sev := "info"
		switch d.Severity {
		case tfplugin6.Diagnostic_ERROR:
			sev = "error"
		case tfplugin6.Diagnostic_WARNING:
			sev = "warning"
		}
		out = append(out, Diagnostic{
			Severity:  sev,
			Summary:   d.Summary,
			Detail:    d.Detail,
			Attribute: formatAttrPathV6(d.Attribute),
		})
	}
	return out
}

func hasErrorDiag(diags []Diagnostic) bool {
	for _, d := range diags {
		if d.Severity == "error" {
			return true
		}
	}
	return false
}

func firstErrorDiag(diags []Diagnostic) string {
	for _, d := range diags {
		if d.Severity == "error" {
			if d.Detail != "" {
				return d.Summary + ": " + d.Detail
			}
			return d.Summary
		}
	}
	return ""
}
