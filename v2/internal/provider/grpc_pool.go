package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fheinonen/substate/v2/internal/provider/tfplugin5"
	"github.com/fheinonen/substate/v2/internal/provider/tfplugin6"
	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-plugin"
	"github.com/zclconf/go-cty/cty"
	ctymsgpack "github.com/zclconf/go-cty/cty/msgpack"
	"google.golang.org/grpc"
)

var providerHandshake = plugin.HandshakeConfig{
	MagicCookieKey:   "TF_PLUGIN_MAGIC_COOKIE",
	MagicCookieValue: "d602bf8f470bc67ca7faa0386276bbdd4330efaf76d1a219cb4d6991ca9872b2",
}

type pluginV5 struct{ plugin.NetRPCUnsupportedPlugin }

func (p *pluginV5) GRPCServer(*plugin.GRPCBroker, *grpc.Server) error { return nil }
func (p *pluginV5) GRPCClient(_ context.Context, _ *plugin.GRPCBroker, c *grpc.ClientConn) (any, error) {
	return tfplugin5.NewProviderClient(c), nil
}

type pluginV6 struct{ plugin.NetRPCUnsupportedPlugin }

func (p *pluginV6) GRPCServer(*plugin.GRPCBroker, *grpc.Server) error { return nil }
func (p *pluginV6) GRPCClient(_ context.Context, _ *plugin.GRPCBroker, c *grpc.ClientConn) (any, error) {
	return tfplugin6.NewProviderClient(c), nil
}

type grpcSchema struct {
	info    ResourceSchema
	ctyType cty.Type
}

type grpcInstance struct {
	key        string
	protoVer   int
	client     *plugin.Client
	v5         tfplugin5.ProviderClient
	v6         tfplugin6.ProviderClient
	resSchemas map[string]*grpcSchema
	inFlight   atomic.Int64
}

type openWaiter struct {
	done chan struct{}
	err  error
}

// GRPCManager runs real Terraform/OpenTofu Protocol v5 & v6 provider plugin binaries
// directly in-process via HashiCorp go-plugin gRPC (zero intermediate JSON-RPC shim!).
type GRPCManager struct {
	mu      sync.Mutex
	open    map[string]*grpcInstance
	opening map[string]*openWaiter
}

func NewGRPCManager() *GRPCManager {
	return &GRPCManager{
		open:    make(map[string]*grpcInstance),
		opening: make(map[string]*openWaiter),
	}
}

func (m *GRPCManager) Open(ctx context.Context, cfg OpenConfig) error {
	if cfg.ProviderKey == "" {
		return fmt.Errorf("provider_key is required")
	}
	if cfg.BinaryPath == "" {
		return fmt.Errorf("binary_path is required for provider %q", cfg.ProviderKey)
	}

	m.mu.Lock()
	if inst, ok := m.open[cfg.ProviderKey]; ok && !inst.client.Exited() {
		m.mu.Unlock()
		return nil
	}
	if w, ok := m.opening[cfg.ProviderKey]; ok {
		m.mu.Unlock()
		select {
		case <-w.done:
			return w.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	w := &openWaiter{done: make(chan struct{})}
	m.opening[cfg.ProviderKey] = w
	m.mu.Unlock()

	inst, err := spawnProviderPlugin(ctx, cfg)

	m.mu.Lock()
	delete(m.opening, cfg.ProviderKey)
	if err == nil {
		m.open[cfg.ProviderKey] = inst
	}
	w.err = err
	close(w.done)
	m.mu.Unlock()
	return err
}

func spawnProviderPlugin(ctx context.Context, cfg OpenConfig) (*grpcInstance, error) {
	cmd := exec.Command(cfg.BinaryPath, cfg.Args...)
	env := os.Environ()
	for k, v := range cfg.Env {
		env = append(env, k+"="+v)
	}
	cmd.Env = env

	client := plugin.NewClient(&plugin.ClientConfig{
		HandshakeConfig: providerHandshake,
		VersionedPlugins: map[int]plugin.PluginSet{
			5: {"provider": &pluginV5{}},
			6: {"provider": &pluginV6{}},
		},
		Cmd:              cmd,
		AllowedProtocols: []plugin.Protocol{plugin.ProtocolGRPC},
		Logger:           hclog.NewNullLogger(),
		AutoMTLS:         true,
	})
	rpcClient, err := client.Client()
	if err != nil {
		client.Kill()
		return nil, fmt.Errorf("start provider %q: %w", cfg.ProviderKey, err)
	}
	raw, err := rpcClient.Dispense("provider")
	if err != nil {
		client.Kill()
		return nil, fmt.Errorf("dispense provider %q: %w", cfg.ProviderKey, err)
	}

	inst := &grpcInstance{
		key:        cfg.ProviderKey,
		client:     client,
		resSchemas: make(map[string]*grpcSchema),
	}

	if v6, ok := raw.(tfplugin6.ProviderClient); ok {
		inst.protoVer = 6
		inst.v6 = v6
		sr, err := v6.GetProviderSchema(ctx, &tfplugin6.GetProviderSchema_Request{})
		if err != nil {
			client.Kill()
			return nil, fmt.Errorf("v6 GetProviderSchema: %w", err)
		}
		for rname, rs := range sr.ResourceSchemas {
			gs, err := convertSchemaV6(cfg.ProviderKey, rname, rs)
			if err != nil {
				client.Kill()
				return nil, err
			}
			inst.resSchemas[rname] = gs
		}
		if sr.Provider != nil {
			ps, err := convertSchemaV6(cfg.ProviderKey, "__provider__", sr.Provider)
			if err == nil {
				cfgVal := mapToCty(cfg.Config, ps.ctyType)
				if mp, err := ctymsgpack.Marshal(cfgVal, ps.ctyType); err == nil {
					_, err = v6.ConfigureProvider(ctx, &tfplugin6.ConfigureProvider_Request{
						Config: &tfplugin6.DynamicValue{Msgpack: mp},
					})
					if err != nil {
						client.Kill()
						return nil, fmt.Errorf("v6 ConfigureProvider: %w", err)
					}
				}
			}
		}
		return inst, nil
	}

	if v5, ok := raw.(tfplugin5.ProviderClient); ok {
		inst.protoVer = 5
		inst.v5 = v5
		sr, err := v5.GetSchema(ctx, &tfplugin5.GetProviderSchema_Request{})
		if err != nil {
			client.Kill()
			return nil, fmt.Errorf("v5 GetSchema: %w", err)
		}
		for rname, rs := range sr.ResourceSchemas {
			gs, err := convertSchemaV5(cfg.ProviderKey, rname, rs)
			if err != nil {
				client.Kill()
				return nil, err
			}
			inst.resSchemas[rname] = gs
		}
		if sr.Provider != nil {
			ps, err := convertSchemaV5(cfg.ProviderKey, "__provider__", sr.Provider)
			if err == nil {
				cfgVal := mapToCty(cfg.Config, ps.ctyType)
				if mp, err := ctymsgpack.Marshal(cfgVal, ps.ctyType); err == nil {
					_, err = v5.Configure(ctx, &tfplugin5.Configure_Request{
						Config: &tfplugin5.DynamicValue{Msgpack: mp},
					})
					if err != nil {
						client.Kill()
						return nil, fmt.Errorf("v5 Configure: %w", err)
					}
				}
			}
		}
		return inst, nil
	}

	client.Kill()
	return nil, fmt.Errorf("unsupported provider protocol for %q", cfg.ProviderKey)
}

func (m *GRPCManager) acquire(providerKey string) (*grpcInstance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.open[providerKey]
	if !ok || inst.client.Exited() {
		return nil, fmt.Errorf("provider %q is not open", providerKey)
	}
	inst.inFlight.Add(1)
	return inst, nil
}

func (m *GRPCManager) ListTypes(_ context.Context, providerKey string) ([]string, error) {
	inst, err := m.acquire(providerKey)
	if err != nil {
		return nil, err
	}
	defer inst.inFlight.Add(-1)
	out := make([]string, 0, len(inst.resSchemas))
	for k := range inst.resSchemas {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func (m *GRPCManager) DescribeSchema(_ context.Context, providerKey, typeName string) (*ResourceSchema, error) {
	inst, err := m.acquire(providerKey)
	if err != nil {
		return nil, err
	}
	defer inst.inFlight.Add(-1)
	gs, ok := inst.resSchemas[typeName]
	if !ok {
		return nil, fmt.Errorf("unknown resource type %q in provider %q", typeName, providerKey)
	}
	cp := gs.info
	return &cp, nil
}

func (m *GRPCManager) ValidateConfig(ctx context.Context, providerKey, typeName string, cfg map[string]any) (*ValidationResult, error) {
	sc, err := m.DescribeSchema(ctx, providerKey, typeName)
	if err != nil {
		return nil, err
	}
	return ValidateAgainstSchema(sc, cfg), nil
}

func (m *GRPCManager) Read(ctx context.Context, req ReadRequest) (*ReadResponse, error) {
	inst, err := m.acquire(req.ProviderKey)
	if err != nil {
		return nil, err
	}
	defer inst.inFlight.Add(-1)
	gs, ok := inst.resSchemas[req.TypeName]
	if !ok {
		return nil, fmt.Errorf("unknown resource type %q", req.TypeName)
	}
	mp, err := ctymsgpack.Marshal(mapToCty(req.CurrentState, gs.ctyType), gs.ctyType)
	if err != nil {
		return nil, err
	}
	if inst.protoVer == 6 {
		resp, err := inst.v6.ReadResource(ctx, &tfplugin6.ReadResource_Request{
			TypeName:     req.TypeName,
			CurrentState: &tfplugin6.DynamicValue{Msgpack: mp},
			Private:      req.Private,
		})
		if err != nil {
			return nil, err
		}
		ns, err := decodeMsgPackMap(resp.NewState.GetMsgpack(), gs.ctyType)
		if err != nil {
			return nil, err
		}
		return &ReadResponse{NewState: ns, Private: resp.Private, Diagnostics: diagsV6(resp.Diagnostics)}, nil
	}
	resp, err := inst.v5.ReadResource(ctx, &tfplugin5.ReadResource_Request{
		TypeName:     req.TypeName,
		CurrentState: &tfplugin5.DynamicValue{Msgpack: mp},
		Private:      req.Private,
	})
	if err != nil {
		return nil, err
	}
	ns, err := decodeMsgPackMap(resp.NewState.GetMsgpack(), gs.ctyType)
	if err != nil {
		return nil, err
	}
	return &ReadResponse{NewState: ns, Private: resp.Private, Diagnostics: diagsV5(resp.Diagnostics)}, nil
}

func (m *GRPCManager) Plan(ctx context.Context, req PlanRequest) (*PlanResponse, error) {
	inst, err := m.acquire(req.ProviderKey)
	if err != nil {
		return nil, err
	}
	defer inst.inFlight.Add(-1)
	gs, ok := inst.resSchemas[req.TypeName]
	if !ok {
		return nil, fmt.Errorf("unknown resource type %q", req.TypeName)
	}
	proposed := computeProposed(req.PriorState, req.Config, &gs.info)
	priorMP, err := ctymsgpack.Marshal(mapToCty(req.PriorState, gs.ctyType), gs.ctyType)
	if err != nil {
		return nil, err
	}
	propMP, err := ctymsgpack.Marshal(mapToCty(proposed, gs.ctyType), gs.ctyType)
	if err != nil {
		return nil, err
	}
	cfgMP, err := ctymsgpack.Marshal(mapToCty(req.Config, gs.ctyType), gs.ctyType)
	if err != nil {
		return nil, err
	}
	if inst.protoVer == 6 {
		resp, err := inst.v6.PlanResourceChange(ctx, &tfplugin6.PlanResourceChange_Request{
			TypeName:         req.TypeName,
			PriorState:       &tfplugin6.DynamicValue{Msgpack: priorMP},
			ProposedNewState: &tfplugin6.DynamicValue{Msgpack: propMP},
			Config:           &tfplugin6.DynamicValue{Msgpack: cfgMP},
			PriorPrivate:     req.PriorPrivate,
		})
		if err != nil {
			return nil, err
		}
		ps, err := decodeMsgPackMap(resp.PlannedState.GetMsgpack(), gs.ctyType)
		if err != nil {
			return nil, err
		}
		var rr []string
		for _, ap := range resp.RequiresReplace {
			rr = append(rr, attrPathV6(ap))
		}
		return &PlanResponse{
			PlannedState:    ps,
			RequiresReplace: rr,
			SensitiveAttrs:  append([]string(nil), gs.info.Sensitive...),
			PlannedPrivate:  resp.PlannedPrivate,
			SchemaVersion:   gs.info.Version,
			Diagnostics:     diagsV6(resp.Diagnostics),
		}, nil
	}
	resp, err := inst.v5.PlanResourceChange(ctx, &tfplugin5.PlanResourceChange_Request{
		TypeName:         req.TypeName,
		PriorState:       &tfplugin5.DynamicValue{Msgpack: priorMP},
		ProposedNewState: &tfplugin5.DynamicValue{Msgpack: propMP},
		Config:           &tfplugin5.DynamicValue{Msgpack: cfgMP},
		PriorPrivate:     req.PriorPrivate,
	})
	if err != nil {
		return nil, err
	}
	ps, err := decodeMsgPackMap(resp.PlannedState.GetMsgpack(), gs.ctyType)
	if err != nil {
		return nil, err
	}
	var rr []string
	for _, ap := range resp.RequiresReplace {
		rr = append(rr, attrPathV5(ap))
	}
	return &PlanResponse{
		PlannedState:    ps,
		RequiresReplace: rr,
		SensitiveAttrs:  append([]string(nil), gs.info.Sensitive...),
		PlannedPrivate:  resp.PlannedPrivate,
		SchemaVersion:   gs.info.Version,
		Diagnostics:     diagsV5(resp.Diagnostics),
	}, nil
}

func (m *GRPCManager) Apply(ctx context.Context, req ApplyRequest) (*ApplyResponse, error) {
	inst, err := m.acquire(req.ProviderKey)
	if err != nil {
		return nil, err
	}
	defer inst.inFlight.Add(-1)
	gs, ok := inst.resSchemas[req.TypeName]
	if !ok {
		return nil, fmt.Errorf("unknown resource type %q", req.TypeName)
	}
	priorMP, err := ctymsgpack.Marshal(mapToCty(req.PriorState, gs.ctyType), gs.ctyType)
	if err != nil {
		return nil, err
	}
	planMP, err := ctymsgpack.Marshal(mapToCty(req.PlannedState, gs.ctyType), gs.ctyType)
	if err != nil {
		return nil, err
	}
	cfgMP, err := ctymsgpack.Marshal(mapToCty(req.Config, gs.ctyType), gs.ctyType)
	if err != nil {
		return nil, err
	}
	if inst.protoVer == 6 {
		resp, err := inst.v6.ApplyResourceChange(ctx, &tfplugin6.ApplyResourceChange_Request{
			TypeName:       req.TypeName,
			PriorState:     &tfplugin6.DynamicValue{Msgpack: priorMP},
			PlannedState:   &tfplugin6.DynamicValue{Msgpack: planMP},
			Config:         &tfplugin6.DynamicValue{Msgpack: cfgMP},
			PlannedPrivate: req.PlannedPrivate,
		})
		if err != nil {
			return nil, err
		}
		ns, err := decodeMsgPackMap(resp.NewState.GetMsgpack(), gs.ctyType)
		if err != nil {
			return nil, err
		}
		return &ApplyResponse{NewState: ns, Private: resp.Private, Diagnostics: diagsV6(resp.Diagnostics)}, nil
	}
	resp, err := inst.v5.ApplyResourceChange(ctx, &tfplugin5.ApplyResourceChange_Request{
		TypeName:       req.TypeName,
		PriorState:     &tfplugin5.DynamicValue{Msgpack: priorMP},
		PlannedState:   &tfplugin5.DynamicValue{Msgpack: planMP},
		Config:         &tfplugin5.DynamicValue{Msgpack: cfgMP},
		PlannedPrivate: req.PlannedPrivate,
	})
	if err != nil {
		return nil, err
	}
	ns, err := decodeMsgPackMap(resp.NewState.GetMsgpack(), gs.ctyType)
	if err != nil {
		return nil, err
	}
	return &ApplyResponse{NewState: ns, Private: resp.Private, Diagnostics: diagsV5(resp.Diagnostics)}, nil
}

func (m *GRPCManager) Close(ctx context.Context) error {
	m.mu.Lock()
	insts := make([]*grpcInstance, 0, len(m.open))
	for _, inst := range m.open {
		insts = append(insts, inst)
	}
	m.open = make(map[string]*grpcInstance)
	m.mu.Unlock()

	for _, inst := range insts {
		stopCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		if inst.protoVer == 6 && inst.v6 != nil {
			_, _ = inst.v6.StopProvider(stopCtx, &tfplugin6.StopProvider_Request{})
		} else if inst.v5 != nil {
			_, _ = inst.v5.Stop(stopCtx, &tfplugin5.Stop_Request{})
		}
		cancel()
		inst.client.Kill()
	}
	return nil
}

// --- Schema & MsgPack helpers ---

func convertSchemaV6(pk, typeName string, s *tfplugin6.Schema) (*grpcSchema, error) {
	info := ResourceSchema{ProviderKey: pk, TypeName: typeName, Version: s.GetVersion(), Attributes: map[string]AttrSchema{}}
	attrTypes := map[string]cty.Type{}
	if b := s.GetBlock(); b != nil {
		for _, a := range b.GetAttributes() {
			var ty cty.Type
			if len(a.GetType()) > 0 {
				_ = ty.UnmarshalJSON(a.GetType())
			}
			if ty == cty.NilType {
				ty = cty.DynamicPseudoType
			}
			attrTypes[a.GetName()] = ty
			info.Attributes[a.GetName()] = AttrSchema{
				Name:        a.GetName(),
				Type:        ty.FriendlyName(),
				Required:    a.GetRequired(),
				Optional:    a.GetOptional(),
				Computed:    a.GetComputed(),
				Sensitive:   a.GetSensitive(),
				Description: a.GetDescription(),
			}
			if a.GetSensitive() {
				info.Sensitive = append(info.Sensitive, a.GetName())
			}
			if a.GetRequired() {
				info.Required = append(info.Required, a.GetName())
			}
		}
	}
	sort.Strings(info.Sensitive)
	sort.Strings(info.Required)
	return &grpcSchema{info: info, ctyType: cty.Object(attrTypes)}, nil
}

func convertSchemaV5(pk, typeName string, s *tfplugin5.Schema) (*grpcSchema, error) {
	info := ResourceSchema{ProviderKey: pk, TypeName: typeName, Version: s.GetVersion(), Attributes: map[string]AttrSchema{}}
	attrTypes := map[string]cty.Type{}
	if b := s.GetBlock(); b != nil {
		for _, a := range b.GetAttributes() {
			var ty cty.Type
			if len(a.GetType()) > 0 {
				_ = ty.UnmarshalJSON(a.GetType())
			}
			if ty == cty.NilType {
				ty = cty.DynamicPseudoType
			}
			attrTypes[a.GetName()] = ty
			info.Attributes[a.GetName()] = AttrSchema{
				Name:        a.GetName(),
				Type:        ty.FriendlyName(),
				Required:    a.GetRequired(),
				Optional:    a.GetOptional(),
				Computed:    a.GetComputed(),
				Sensitive:   a.GetSensitive(),
				Description: a.GetDescription(),
			}
			if a.GetSensitive() {
				info.Sensitive = append(info.Sensitive, a.GetName())
			}
			if a.GetRequired() {
				info.Required = append(info.Required, a.GetName())
			}
		}
	}
	sort.Strings(info.Sensitive)
	sort.Strings(info.Required)
	return &grpcSchema{info: info, ctyType: cty.Object(attrTypes)}, nil
}

func computeProposed(prior, cfg map[string]any, sc *ResourceSchema) map[string]any {
	if cfg == nil {
		return nil
	}
	out := make(map[string]any, len(sc.Attributes))
	for name, attr := range sc.Attributes {
		cv, hasCfg := cfg[name]
		if hasCfg && cv != nil {
			out[name] = cv
			continue
		}
		if prior != nil && attr.Computed {
			if pv, hasPrior := prior[name]; hasPrior {
				out[name] = pv
				continue
			}
		}
		if attr.Computed && !attr.Optional && !attr.Required {
			out[name] = map[string]any{UnknownSentinelKey: true}
		} else {
			out[name] = nil
		}
	}
	return out
}

func mapToCty(m map[string]any, ty cty.Type) cty.Value {
	if m == nil {
		return cty.NullVal(ty)
	}
	if !ty.IsObjectType() {
		return anyToCty(m, ty)
	}
	vals := make(map[string]cty.Value, len(ty.AttributeTypes()))
	for k, at := range ty.AttributeTypes() {
		vals[k] = anyToCty(m[k], at)
	}
	return cty.ObjectVal(vals)
}

func anyToCty(v any, ty cty.Type) cty.Value {
	if v == nil {
		return cty.NullVal(ty)
	}
	if mp, ok := v.(map[string]any); ok {
		if u, ok := mp[UnknownSentinelKey].(bool); ok && u {
			return cty.UnknownVal(ty)
		}
	}
	switch {
	case ty == cty.String:
		if s, ok := v.(string); ok {
			return cty.StringVal(s)
		}
		return cty.StringVal(fmt.Sprintf("%v", v))
	case ty == cty.Bool:
		if b, ok := v.(bool); ok {
			return cty.BoolVal(b)
		}
		return cty.NullVal(cty.Bool)
	case ty == cty.Number:
		switch n := v.(type) {
		case int:
			return cty.NumberIntVal(int64(n))
		case int64:
			return cty.NumberIntVal(n)
		case float64:
			return cty.NumberFloatVal(n)
		case json.Number:
			if f, _, err := big.ParseFloat(n.String(), 10, 512, big.ToNearestEven); err == nil {
				return cty.NumberVal(f)
			}
		}
		return cty.NullVal(cty.Number)
	case ty.IsMapType():
		mp, ok := v.(map[string]any)
		if !ok {
			return cty.NullVal(ty)
		}
		if len(mp) == 0 {
			return cty.MapValEmpty(ty.ElementType())
		}
		out := make(map[string]cty.Value, len(mp))
		for k, ev := range mp {
			out[k] = anyToCty(ev, ty.ElementType())
		}
		return cty.MapVal(out)
	case ty.IsListType() || ty.IsSetType():
		arr, ok := v.([]any)
		if !ok {
			return cty.NullVal(ty)
		}
		if len(arr) == 0 {
			if ty.IsSetType() {
				return cty.SetValEmpty(ty.ElementType())
			}
			return cty.ListValEmpty(ty.ElementType())
		}
		elems := make([]cty.Value, len(arr))
		for i, ev := range arr {
			elems[i] = anyToCty(ev, ty.ElementType())
		}
		if ty.IsSetType() {
			return cty.SetVal(elems)
		}
		return cty.ListVal(elems)
	case ty.IsObjectType():
		if mp, ok := v.(map[string]any); ok {
			return mapToCty(mp, ty)
		}
	}
	return cty.NullVal(ty)
}

func decodeMsgPackMap(raw []byte, ty cty.Type) (map[string]any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	val, err := ctymsgpack.Unmarshal(raw, ty)
	if err != nil {
		return nil, err
	}
	if val.IsNull() {
		return nil, nil
	}
	res, ok := ctyToAny(val).(map[string]any)
	if !ok {
		return nil, nil
	}
	return res, nil
}

func ctyToAny(v cty.Value) any {
	if !v.IsKnown() {
		return map[string]any{UnknownSentinelKey: true}
	}
	if v.IsNull() {
		return nil
	}
	ty := v.Type()
	switch {
	case ty == cty.String:
		return v.AsString()
	case ty == cty.Bool:
		return v.True()
	case ty == cty.Number:
		f, _ := v.AsBigFloat().Float64()
		return f
	case ty.IsObjectType() || ty.IsMapType():
		out := make(map[string]any)
		it := v.ElementIterator()
		for it.Next() {
			k, ev := it.Element()
			out[k.AsString()] = ctyToAny(ev)
		}
		return out
	case ty.IsListType() || ty.IsSetType() || ty.IsTupleType():
		var out []any
		it := v.ElementIterator()
		for it.Next() {
			_, ev := it.Element()
			out = append(out, ctyToAny(ev))
		}
		return out
	}
	return nil
}

func diagsV6(in []*tfplugin6.Diagnostic) []Diagnostic {
	var out []Diagnostic
	for _, d := range in {
		sev := "warning"
		if d.GetSeverity() == tfplugin6.Diagnostic_ERROR {
			sev = "error"
		}
		out = append(out, Diagnostic{Severity: sev, Summary: d.GetSummary(), Detail: d.GetDetail(), AttrPath: attrPathV6(d.GetAttribute())})
	}
	return out
}

func diagsV5(in []*tfplugin5.Diagnostic) []Diagnostic {
	var out []Diagnostic
	for _, d := range in {
		sev := "warning"
		if d.GetSeverity() == tfplugin5.Diagnostic_ERROR {
			sev = "error"
		}
		out = append(out, Diagnostic{Severity: sev, Summary: d.GetSummary(), Detail: d.GetDetail(), AttrPath: attrPathV5(d.GetAttribute())})
	}
	return out
}

func attrPathV6(ap *tfplugin6.AttributePath) string {
	if ap == nil {
		return ""
	}
	var parts []string
	for _, s := range ap.GetSteps() {
		switch sel := s.Selector.(type) {
		case *tfplugin6.AttributePath_Step_AttributeName:
			parts = append(parts, sel.AttributeName)
		case *tfplugin6.AttributePath_Step_ElementKeyString:
			parts = append(parts, sel.ElementKeyString)
		case *tfplugin6.AttributePath_Step_ElementKeyInt:
			parts = append(parts, fmt.Sprintf("%d", sel.ElementKeyInt))
		}
	}
	return strings.Join(parts, ".")
}

func attrPathV5(ap *tfplugin5.AttributePath) string {
	if ap == nil {
		return ""
	}
	var parts []string
	for _, s := range ap.GetSteps() {
		switch sel := s.Selector.(type) {
		case *tfplugin5.AttributePath_Step_AttributeName:
			parts = append(parts, sel.AttributeName)
		case *tfplugin5.AttributePath_Step_ElementKeyString:
			parts = append(parts, sel.ElementKeyString)
		case *tfplugin5.AttributePath_Step_ElementKeyInt:
			parts = append(parts, fmt.Sprintf("%d", sel.ElementKeyInt))
		}
	}
	return strings.Join(parts, ".")
}
