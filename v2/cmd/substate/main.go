package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/fheinonen/substate/v2/internal/blueprint"
	"github.com/fheinonen/substate/v2/internal/drift"
	"github.com/fheinonen/substate/v2/internal/mcp"
	"github.com/fheinonen/substate/v2/internal/projection"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
	"github.com/fheinonen/substate/v2/internal/ui"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	global := flag.NewFlagSet("substate", flag.ContinueOnError)
	dbDSN := global.String("db", "substate-v2.db", "GraphStore DSN (SQLite file path, :memory:, or postgres://...)")
	providerMode := global.String("provider-mode", "memory", "Provider backend: memory | grpc")
	var providerBins multiFlag
	var providerCfgs multiFlag
	global.Var(&providerBins, "provider-bin", "Real Terraform provider plugin mapping key=/path/to/binary (repeatable)")
	global.Var(&providerCfgs, "provider-config", "Optional provider ConfigureProvider JSON mapping key={...} (repeatable)")

	if err := global.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	args := global.Args()
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printUsage()
		return
	}

	st, err := store.OpenStore(ctx, *dbDSN)
	if err != nil {
		emitAndExit(nil, err)
	}
	defer st.Close()

	var pm provider.Manager
	if *providerMode == "grpc" || len(providerBins) > 0 {
		cfgByKey := make(map[string]map[string]any)
		for _, spec := range providerCfgs {
			parts := strings.SplitN(spec, "=", 2)
			if len(parts) != 2 {
				emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("invalid --provider-config %q (expected key={...})", spec), false, "use --provider-config aws='{\"region\":\"us-east-1\"}'", nil))
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(parts[1]), &m); err != nil {
				emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("invalid JSON for --provider-config %s: %v", parts[0], err), false, "provide valid JSON object", nil))
			}
			cfgByKey[parts[0]] = m
		}
		gm := provider.NewGRPCManager()
		for _, spec := range providerBins {
			parts := strings.SplitN(spec, "=", 2)
			if len(parts) != 2 {
				emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("invalid --provider-bin %q (expected key=/path)", spec), false, "use --provider-bin aws=/path/to/terraform-provider-aws", nil))
			}
			if err := gm.Open(ctx, provider.OpenConfig{ProviderKey: parts[0], BinaryPath: parts[1], Config: cfgByKey[parts[0]]}); err != nil {
				emitAndExit(nil, err)
			}
		}
		pm = gm
	} else {
		pm = provider.NewMemoryManager()
	}
	defer pm.Close(ctx)

	eng := tx.NewEngine(st, pm)

	switch args[0] {
	case "mcp":
		fs := flag.NewFlagSet("mcp", flag.ExitOnError)
		uiAddr := fs.String("ui-addr", "", "Optional Mission Control HTTP address to serve alongside MCP (e.g. 127.0.0.1:8080)")
		_ = fs.Parse(args[1:])
		if *uiAddr != "" {
			uiSrv := &http.Server{
				Addr:              *uiAddr,
				Handler:           ui.NewServer(eng).Handler(),
				ReadHeaderTimeout: 10 * time.Second,
			}
			go func() {
				fmt.Fprintf(os.Stderr, "substate mission control listening on http://%s\n", *uiAddr)
				if err := uiSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					fmt.Fprintf(os.Stderr, "mission control server error: %v\n", err)
				}
			}()
			defer func() {
				shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = uiSrv.Shutdown(shCtx)
			}()
		}
		srv := mcp.NewServer(eng)
		if err := srv.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "mcp server error: %v\n", err)
			os.Exit(1)
		}
		return

	case "ui":
		handleUI(ctx, eng, args[1:])
		return

	case "watch":
		handleWatch(ctx, eng, args[1:])
		return

	case "locks":
		data, err := eng.ListLocks(ctx)
		emitAndExit(data, err)

	case "schema":
		handleSchema(ctx, eng, args[1:])

	case "graph":
		handleGraph(ctx, eng, args[1:])

	case "claim":
		handleClaim(ctx, eng, args[1:])

	case "policy":
		handlePolicy(ctx, eng, args[1:])

	case "tx":
		handleTx(ctx, eng, args[1:])

	case "blueprint":
		handleBlueprint(ctx, eng, args[1:])

	case "drift":
		handleDrift(ctx, eng, args[1:])

	case "hcl":
		handleHCL(ctx, eng, args[1:])

	case "state":
		handleState(ctx, eng, args[1:])

	default:
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("unknown command %q", args[0]), false, "run 'substate help' for valid commands", nil))
	}
}

func handleSchema(ctx context.Context, eng *tx.Engine, args []string) {
	if len(args) == 0 {
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "schema subcommand required (list|describe|validate)", false, "use schema list|describe|validate", nil))
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("schema list", flag.ExitOnError)
		pk := fs.String("provider", "aws", "Provider key")
		_ = fs.Parse(args[1:])
		data, err := eng.ListTypes(ctx, *pk)
		emitAndExit(data, err)
	case "describe":
		fs := flag.NewFlagSet("schema describe", flag.ExitOnError)
		pk := fs.String("provider", "aws", "Provider key")
		tp := fs.String("type", "", "Resource type")
		_ = fs.Parse(args[1:])
		data, err := eng.DescribeSchema(ctx, *pk, *tp)
		emitAndExit(data, err)
	case "validate":
		fs := flag.NewFlagSet("schema validate", flag.ExitOnError)
		pk := fs.String("provider", "aws", "Provider key")
		tp := fs.String("type", "", "Resource type")
		cfgRaw := fs.String("config", "{}", "JSON config object")
		_ = fs.Parse(args[1:])
		var cfg map[string]any
		if err := json.Unmarshal([]byte(*cfgRaw), &cfg); err != nil {
			emitAndExit(nil, err)
		}
		data, err := eng.ValidateConfig(ctx, *pk, *tp, cfg)
		emitAndExit(data, err)
	default:
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "unknown schema subcommand: "+args[0], false, "use list|describe|validate", nil))
	}
}

func handleGraph(ctx context.Context, eng *tx.Engine, args []string) {
	if len(args) == 0 {
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "graph subcommand required (query|neighbors|impact|annotate)", false, "use graph query|neighbors|impact|annotate", nil))
	}
	switch args[0] {
	case "query":
		fs := flag.NewFlagSet("graph query", flag.ExitOnError)
		prefix := fs.String("prefix", "", "Node ID prefix")
		tp := fs.String("type", "", "Resource type")
		pk := fs.String("provider", "", "Provider key")
		acct := fs.String("account", "", "Account ID")
		reg := fs.String("region", "", "Region")
		_ = fs.Parse(args[1:])
		data, err := eng.QueryNodes(ctx, store.NodeFilter{Prefix: *prefix, TypeName: *tp, ProviderKey: *pk, AccountID: *acct, Region: *reg})
		emitAndExit(data, err)
	case "neighbors":
		fs := flag.NewFlagSet("graph neighbors", flag.ExitOnError)
		nid := fs.String("node", "", "Center node ID")
		depth := fs.Int("depth", 1, "Hop depth")
		_ = fs.Parse(args[1:])
		data, err := eng.Neighbors(ctx, *nid, *depth)
		emitAndExit(data, err)
	case "impact":
		fs := flag.NewFlagSet("graph impact", flag.ExitOnError)
		nodes := fs.String("nodes", "", "Comma-separated node IDs")
		_ = fs.Parse(args[1:])
		data, err := eng.Impact(ctx, splitCSV(*nodes))
		emitAndExit(data, err)
	case "annotate":
		fs := flag.NewFlagSet("graph annotate", flag.ExitOnError)
		nid := fs.String("node", "", "Node ID")
		key := fs.String("key", "", "Annotation key")
		val := fs.String("value", "", "Annotation value")
		pinned := fs.Bool("pinned", false, "Pin as constraint")
		author := fs.String("author", "cli", "Author")
		_ = fs.Parse(args[1:])
		data, err := eng.AnnotateNode(ctx, tx.AnnotateReq{NodeID: *nid, Key: *key, Value: *val, Pinned: *pinned, Author: *author})
		emitAndExit(data, err)
	default:
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "unknown graph subcommand: "+args[0], false, "use query|neighbors|impact|annotate", nil))
	}
}

func handleClaim(ctx context.Context, eng *tx.Engine, args []string) {
	if len(args) == 0 {
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "claim subcommand required (acquire|release|list)", false, "use claim acquire|release|list", nil))
	}
	switch args[0] {
	case "acquire":
		fs := flag.NewFlagSet("claim acquire", flag.ExitOnError)
		agent := fs.String("agent", "cli", "Agent ID")
		txID := fs.String("tx", "", "Optional tx ID")
		intent := fs.String("intent", "", "Intent description")
		nodes := fs.String("nodes", "", "Comma-separated node IDs")
		ttl := fs.Int64("ttl", 300, "TTL seconds")
		_ = fs.Parse(args[1:])
		data, err := eng.ClaimSubgraph(ctx, tx.ClaimReq{AgentID: *agent, TxID: *txID, Intent: *intent, NodeIDs: splitCSV(*nodes), TTLSec: *ttl})
		emitAndExit(data, err)
	case "release":
		fs := flag.NewFlagSet("claim release", flag.ExitOnError)
		agent := fs.String("agent", "", "Agent ID")
		txID := fs.String("tx", "", "Tx ID")
		nodes := fs.String("nodes", "", "Comma-separated node IDs")
		_ = fs.Parse(args[1:])
		err := eng.ReleaseClaim(ctx, *agent, *txID, splitCSV(*nodes))
		emitAndExit(map[string]any{"released": true}, err)
	case "list":
		fs := flag.NewFlagSet("claim list", flag.ExitOnError)
		nodes := fs.String("nodes", "", "Optional comma-separated node IDs")
		_ = fs.Parse(args[1:])
		data, err := eng.ListClaims(ctx, splitCSV(*nodes))
		emitAndExit(data, err)
	default:
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "unknown claim subcommand: "+args[0], false, "use acquire|release|list", nil))
	}
}

func handlePolicy(ctx context.Context, eng *tx.Engine, args []string) {
	if len(args) == 0 {
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "policy subcommand required (set|list)", false, "use policy set|list", nil))
	}
	switch args[0] {
	case "set":
		fs := flag.NewFlagSet("policy set", flag.ExitOnError)
		raw := fs.String("json", "", "AgentPolicy JSON object")
		_ = fs.Parse(args[1:])
		var pol store.AgentPolicy
		if err := json.Unmarshal([]byte(*raw), &pol); err != nil {
			emitAndExit(nil, err)
		}
		data, err := eng.SetPolicy(ctx, &pol)
		emitAndExit(data, err)
	case "list":
		data, err := eng.ListPolicies(ctx)
		emitAndExit(data, err)
	default:
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "unknown policy subcommand: "+args[0], false, "use set|list", nil))
	}
}

func handleTx(ctx context.Context, eng *tx.Engine, args []string) {
	if len(args) == 0 {
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "tx subcommand required (begin|patch|simulate|approve|commit|abort|rollback)", false, "use tx begin|patch|simulate|approve|commit|abort|rollback", nil))
	}
	switch args[0] {
	case "begin":
		fs := flag.NewFlagSet("tx begin", flag.ExitOnError)
		agent := fs.String("agent", "cli", "Agent ID")
		desc := fs.String("desc", "", "Description")
		claims := fs.String("claim", "", "Comma-separated nodes to claim")
		_ = fs.Parse(args[1:])
		data, err := eng.Begin(ctx, tx.BeginReq{AgentID: *agent, Description: *desc, ClaimNodes: splitCSV(*claims)})
		emitAndExit(data, err)
	case "patch":
		fs := flag.NewFlagSet("tx patch", flag.ExitOnError)
		txID := fs.String("tx", "", "Transaction ID")
		op := fs.String("op", "UPSERT", "UPSERT | PATCH_ATTRS | DELETE")
		nid := fs.String("node", "", "Node ID")
		pk := fs.String("provider", "", "Provider key")
		tp := fs.String("type", "", "Resource type")
		acct := fs.String("account", "", "Account ID")
		reg := fs.String("region", "", "Region")
		cfgRaw := fs.String("config", "{}", "JSON config object")
		_ = fs.Parse(args[1:])
		var cfg map[string]any
		if err := json.Unmarshal([]byte(*cfgRaw), &cfg); err != nil {
			emitAndExit(nil, err)
		}
		data, err := eng.Patch(ctx, tx.PatchReq{
			TxID: *txID, Op: store.PatchOpType(*op), NodeID: *nid,
			ProviderKey: *pk, TypeName: *tp, AccountID: *acct, Region: *reg, Config: cfg,
		})
		emitAndExit(data, err)
	case "simulate":
		fs := flag.NewFlagSet("tx simulate", flag.ExitOnError)
		txID := fs.String("tx", "", "Transaction ID")
		refresh := fs.String("refresh-mode", "auto", "auto | all | deps | none")
		depAge := fs.Int64("dep-max-age", 300, "Upstream dependency cone max age seconds")
		_ = fs.Parse(args[1:])
		data, err := eng.Simulate(ctx, tx.SimulateReq{TxID: *txID, RefreshMode: *refresh, DepMaxAgeSec: *depAge})
		emitAndExit(data, err)
	case "approve":
		fs := flag.NewFlagSet("tx approve", flag.ExitOnError)
		txID := fs.String("tx", "", "Transaction ID")
		digest := fs.String("digest", "", "Exact plan_digest")
		approver := fs.String("approver", "", "Approver identity")
		reason := fs.String("reason", "", "Reason")
		_ = fs.Parse(args[1:])
		data, err := eng.Approve(ctx, tx.ApproveReq{TxID: *txID, PlanDigest: *digest, Approver: *approver, Reason: *reason})
		emitAndExit(data, err)
	case "commit":
		fs := flag.NewFlagSet("tx commit", flag.ExitOnError)
		txID := fs.String("tx", "", "Transaction ID")
		digest := fs.String("digest", "", "Exact plan_digest")
		idem := fs.String("idempotency-key", "", "Unique idempotency key")
		canary := fs.Int("canary", 0, "Optional Wave 0 canary count")
		_ = fs.Parse(args[1:])
		data, err := eng.Commit(ctx, tx.CommitReq{TxID: *txID, PlanDigest: *digest, IdempotencyKey: *idem, CanaryCount: *canary})
		emitAndExit(data, err)
	case "abort":
		fs := flag.NewFlagSet("tx abort", flag.ExitOnError)
		txID := fs.String("tx", "", "Transaction ID")
		agent := fs.String("agent", "", "Agent ID")
		_ = fs.Parse(args[1:])
		err := eng.Abort(ctx, *txID, *agent)
		emitAndExit(map[string]any{"aborted": true, "tx_id": *txID}, err)
	case "rollback":
		fs := flag.NewFlagSet("tx rollback", flag.ExitOnError)
		runID := fs.String("run", "", "Run ID")
		agent := fs.String("agent", "cli", "Agent/Operator ID")
		force := fs.Bool("force", false, "Override fencing conflict guard")
		_ = fs.Parse(args[1:])
		data, err := eng.Rollback(ctx, tx.RollbackReq{RunID: *runID, AgentID: *agent, Force: *force})
		emitAndExit(data, err)
	case "patch-where":
		fs := flag.NewFlagSet("tx patch-where", flag.ExitOnError)
		txID := fs.String("tx", "", "Transaction ID")
		prefix := fs.String("prefix", "", "Node prefix filter")
		tp := fs.String("type", "", "Resource type filter")
		region := fs.String("region", "", "Region filter")
		downstream := fs.String("downstream-of", "", "Scope to transitive downstream of node")
		cfgRaw := fs.String("config", "{}", "JSON attributes to merge/set")
		_ = fs.Parse(args[1:])
		var cfg map[string]any
		if err := json.Unmarshal([]byte(*cfgRaw), &cfg); err != nil {
			emitAndExit(nil, err)
		}
		data, err := eng.PatchWhere(ctx, tx.PatchWhereReq{
			TxID: *txID, DownstreamOf: *downstream, Config: cfg,
			Filter: store.NodeFilter{Prefix: *prefix, TypeName: *tp, Region: *region},
		})
		emitAndExit(data, err)
	case "rebase":
		fs := flag.NewFlagSet("tx rebase", flag.ExitOnError)
		txID := fs.String("tx", "", "Transaction ID")
		strategy := fs.String("strategy", "fail_on_conflict", "fail_on_conflict | ours")
		_ = fs.Parse(args[1:])
		data, err := eng.Rebase(ctx, tx.RebaseReq{TxID: *txID, Strategy: *strategy})
		emitAndExit(data, err)
	default:
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "unknown tx subcommand: "+args[0], false, "use begin|patch|patch-where|rebase|simulate|approve|commit|abort|rollback", nil))
	}
}

func handleBlueprint(ctx context.Context, eng *tx.Engine, args []string) {
	if len(args) == 0 {
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "blueprint subcommand required (register|list|describe|instances|instantiate|reconfigure|upgrade|destroy)", false, "use blueprint register|list|describe|instances|instantiate|reconfigure|upgrade|destroy", nil))
	}
	switch args[0] {
	case "register":
		fs := flag.NewFlagSet("blueprint register", flag.ExitOnError)
		file := fs.String("file", "", "Path to Blueprint Spec JSON file")
		raw := fs.String("json", "", "Inline Blueprint Spec JSON")
		author := fs.String("author", "cli", "Author identity")
		_ = fs.Parse(args[1:])
		var b []byte
		var err error
		if *file != "" {
			b, err = os.ReadFile(*file)
			if err != nil {
				emitAndExit(nil, err)
			}
		} else if *raw != "" {
			b = []byte(*raw)
		} else {
			emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "--file or --json is required", false, "provide blueprint spec JSON", nil))
		}
		var sp blueprint.Spec
		if err := json.Unmarshal(b, &sp); err != nil {
			emitAndExit(nil, err)
		}
		data, err := blueprint.Register(ctx, eng, sp, *author)
		emitAndExit(data, err)
	case "list":
		data, err := blueprint.List(ctx, eng)
		emitAndExit(data, err)
	case "describe":
		fs := flag.NewFlagSet("blueprint describe", flag.ExitOnError)
		id := fs.String("id", "", "Blueprint ID")
		ver := fs.String("version", "", "Optional blueprint version (defaults to latest)")
		_ = fs.Parse(args[1:])
		data, err := blueprint.Describe(ctx, eng, *id, *ver)
		emitAndExit(data, err)
	case "instances":
		fs := flag.NewFlagSet("blueprint instances", flag.ExitOnError)
		id := fs.String("id", "", "Optional blueprint ID filter")
		_ = fs.Parse(args[1:])
		data, err := blueprint.ListInstances(ctx, eng, *id)
		emitAndExit(data, err)
	case "instantiate":
		fs := flag.NewFlagSet("blueprint instantiate", flag.ExitOnError)
		id := fs.String("id", "", "Blueprint ID")
		ver := fs.String("version", "v1", "Blueprint version")
		inst := fs.String("instance", "", "Optional instance name (defaults to params.name)")
		txID := fs.String("tx", "", "Optional existing tx_id")
		agent := fs.String("agent", "cli", "Agent ID")
		paramsRaw := fs.String("params", "{}", "JSON parameter map")
		_ = fs.Parse(args[1:])
		var params map[string]any
		if err := json.Unmarshal([]byte(*paramsRaw), &params); err != nil {
			emitAndExit(nil, err)
		}
		data, err := blueprint.Instantiate(ctx, eng, blueprint.InstantiateReq{
			TxID: *txID, AgentID: *agent, BlueprintID: *id, Version: *ver, Instance: *inst, Params: params,
		})
		emitAndExit(data, err)
	case "reconfigure":
		fs := flag.NewFlagSet("blueprint reconfigure", flag.ExitOnError)
		id := fs.String("id", "", "Blueprint ID")
		inst := fs.String("instance", "", "Instance name")
		ver := fs.String("version", "", "Optional new blueprint version")
		txID := fs.String("tx", "", "Optional existing tx_id")
		agent := fs.String("agent", "cli", "Agent ID")
		paramsRaw := fs.String("params", "{}", "JSON parameter patch map")
		_ = fs.Parse(args[1:])
		var params map[string]any
		if err := json.Unmarshal([]byte(*paramsRaw), &params); err != nil {
			emitAndExit(nil, err)
		}
		data, err := blueprint.Reconfigure(ctx, eng, blueprint.ReconfigureReq{
			TxID: *txID, AgentID: *agent, BlueprintID: *id, Instance: *inst, Version: *ver, ParamPatch: params,
		})
		emitAndExit(data, err)
	case "upgrade":
		fs := flag.NewFlagSet("blueprint upgrade", flag.ExitOnError)
		id := fs.String("id", "", "Blueprint ID")
		from := fs.String("from", "v1", "Current version")
		to := fs.String("to", "v2", "Target version")
		insts := fs.String("instances", "", "Optional comma-separated subset of instance names")
		txID := fs.String("tx", "", "Optional existing tx_id")
		agent := fs.String("agent", "cli", "Agent ID")
		_ = fs.Parse(args[1:])
		data, err := blueprint.Upgrade(ctx, eng, blueprint.UpgradeReq{
			TxID: *txID, AgentID: *agent, BlueprintID: *id, FromVersion: *from, ToVersion: *to, Instances: splitCSV(*insts),
		})
		emitAndExit(data, err)
	case "destroy":
		fs := flag.NewFlagSet("blueprint destroy", flag.ExitOnError)
		id := fs.String("id", "", "Blueprint ID")
		inst := fs.String("instance", "", "Instance name")
		txID := fs.String("tx", "", "Optional existing tx_id")
		agent := fs.String("agent", "cli", "Agent ID")
		_ = fs.Parse(args[1:])
		data, err := blueprint.Destroy(ctx, eng, blueprint.DestroyReq{
			TxID: *txID, AgentID: *agent, BlueprintID: *id, Instance: *inst,
		})
		emitAndExit(data, err)
	default:
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "unknown blueprint subcommand: "+args[0], false, "use register|list|describe|instances|instantiate|reconfigure|upgrade|destroy", nil))
	}
}

func handleDrift(ctx context.Context, eng *tx.Engine, args []string) {
	if len(args) == 0 {
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "drift subcommand required (ingest|list|resolve)", false, "use drift ingest|list|resolve", nil))
	}
	switch args[0] {
	case "ingest":
		fs := flag.NewFlagSet("drift ingest", flag.ExitOnError)
		nid := fs.String("node", "", "Explicit node ID")
		actor := fs.String("actor", "", "Actor principal ARN")
		ua := fs.String("user-agent", "", "User agent")
		eventName := fs.String("event-name", "", "Event name")
		eventFile := fs.String("event-file", "", "Optional CloudTrail/EventBridge JSON file")
		_ = fs.Parse(args[1:])
		req := drift.IngestReq{NodeID: *nid, ActorPrincipal: *actor, UserAgent: *ua, EventName: *eventName}
		if *eventFile != "" {
			b, err := os.ReadFile(*eventFile)
			if err != nil {
				emitAndExit(nil, err)
			}
			var ev map[string]any
			if err := json.Unmarshal(b, &ev); err != nil {
				emitAndExit(nil, err)
			}
			req.CloudTrailEvent = ev
		}
		data, err := drift.IngestEvent(ctx, eng, req)
		emitAndExit(data, err)
	case "list":
		fs := flag.NewFlagSet("drift list", flag.ExitOnError)
		st := fs.String("status", "", "Optional status filter")
		_ = fs.Parse(args[1:])
		data, err := eng.Store.ListDriftTickets(ctx, store.DriftTicketStatus(*st))
		emitAndExit(data, err)
	case "resolve":
		fs := flag.NewFlagSet("drift resolve", flag.ExitOnError)
		tid := fs.String("ticket", "", "Ticket ID")
		choice := fs.String("choice", "", "revert | adopt | dismiss")
		actor := fs.String("actor", "cli", "Resolving actor")
		reason := fs.String("reason", "", "Reason")
		_ = fs.Parse(args[1:])
		data, err := drift.ResolveTicket(ctx, eng, drift.ResolveReq{
			TicketID: *tid, Choice: *choice, Actor: *actor, Reason: *reason,
		})
		emitAndExit(data, err)
	default:
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "unknown drift subcommand: "+args[0], false, "use ingest|list|resolve", nil))
	}
}

func handleHCL(ctx context.Context, eng *tx.Engine, args []string) {
	if len(args) == 0 {
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "hcl subcommand required (import|import-tfjson|export)", false, "use hcl import|import-tfjson|export", nil))
	}
	switch args[0] {
	case "import":
		fs := flag.NewFlagSet("hcl import", flag.ExitOnError)
		path := fs.String("path", ".", "Path to .tf file or directory")
		txID := fs.String("tx", "", "Optional existing transaction ID")
		agent := fs.String("agent", "cli", "Agent ID")
		acct := fs.String("account", "", "Account ID")
		reg := fs.String("region", "", "Region")
		nodePrefix := fs.String("node-prefix", "", "Optional namespace prefix for multi-workspace isolation")
		prune := fs.Bool("prune", false, "Delete tracked nodes absent from HCL")
		prunePrefix := fs.String("prune-prefix", "", "Optional prefix restricting which nodes --prune may delete")
		_ = fs.Parse(args[1:])
		data, err := projection.ImportIntoBranch(ctx, eng, projection.ImportReq{
			TxID: *txID, AgentID: *agent, Path: *path, AccountID: *acct, Region: *reg,
			NodePrefix: *nodePrefix, PruneMissing: *prune, PrunePrefix: *prunePrefix,
		})
		emitAndExit(data, err)
	case "import-tfjson":
		fs := flag.NewFlagSet("hcl import-tfjson", flag.ExitOnError)
		path := fs.String("path", "", "Path to terraform/tofu show -json file")
		txID := fs.String("tx", "", "Optional existing transaction ID")
		agent := fs.String("agent", "cli", "Agent ID")
		acct := fs.String("account", "", "Account ID")
		reg := fs.String("region", "", "Region")
		prov := fs.String("provider", "", "Optional provider key override")
		nodePrefix := fs.String("node-prefix", "", "Optional namespace prefix for multi-workspace isolation")
		prune := fs.Bool("prune", false, "Delete tracked nodes absent from JSON")
		prunePrefix := fs.String("prune-prefix", "", "Optional prefix restricting which nodes --prune may delete")
		_ = fs.Parse(args[1:])
		data, err := projection.ImportEvaluatedTFJSON(ctx, eng, projection.ImportTFJSONReq{
			TxID: *txID, AgentID: *agent, Path: *path, AccountID: *acct, Region: *reg, ProviderKey: *prov,
			NodePrefix: *nodePrefix, PruneMissing: *prune, PrunePrefix: *prunePrefix,
		})
		emitAndExit(data, err)
	case "export":
		fs := flag.NewFlagSet("hcl export", flag.ExitOnError)
		out := fs.String("out", "", "Optional output .tf path")
		prefix := fs.String("prefix", "", "Optional node prefix filter")
		_ = fs.Parse(args[1:])
		data, err := projection.ExportHCL(ctx, eng, projection.ExportReq{
			OutputPath: *out,
			Filter:     store.NodeFilter{Prefix: *prefix},
		})
		emitAndExit(data, err)
	default:
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "unknown hcl subcommand: "+args[0], false, "use import|import-tfjson|export", nil))
	}
}

func handleState(ctx context.Context, eng *tx.Engine, args []string) {
	if len(args) == 0 {
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "state subcommand required (import-tfstate|export-tfstate)", false, "use state import-tfstate|export-tfstate", nil))
	}
	switch args[0] {
	case "import-tfstate":
		fs := flag.NewFlagSet("state import-tfstate", flag.ExitOnError)
		path := fs.String("path", "terraform.tfstate", "Path to terraform.tfstate v4 JSON file")
		acct := fs.String("account", "", "Account ID")
		reg := fs.String("region", "", "Region")
		prov := fs.String("provider", "", "Optional provider key override")
		nodePrefix := fs.String("node-prefix", "", "Optional namespace prefix (e.g. legacy.) for multi-workspace isolation")
		actor := fs.String("actor", "cli", "Importing operator/agent ID")
		_ = fs.Parse(args[1:])
		data, err := projection.ImportTFState(ctx, eng, projection.ImportTFStateReq{
			Path: *path, AccountID: *acct, Region: *reg, ProviderKey: *prov, NodePrefix: *nodePrefix, Actor: *actor,
		})
		emitAndExit(data, err)
	case "export-tfstate":
		fs := flag.NewFlagSet("state export-tfstate", flag.ExitOnError)
		out := fs.String("out", "", "Output terraform.tfstate path (written atomically with mode 0600)")
		prefix := fs.String("prefix", "", "Optional node prefix filter")
		stripPrefix := fs.String("strip-prefix", "", "Optional prefix to strip from exported Terraform addresses")
		serial := fs.Int64("serial", 0, "Optional state serial")
		lineage := fs.String("lineage", "", "Optional state lineage UUID")
		tfVer := fs.String("tf-version", "1.9.0", "terraform_version metadata")
		_ = fs.Parse(args[1:])
		data, err := projection.ExportTFState(ctx, eng, projection.ExportTFStateReq{
			OutputPath:       *out,
			Filter:           store.NodeFilter{Prefix: *prefix},
			StripPrefix:      *stripPrefix,
			Serial:           *serial,
			Lineage:          *lineage,
			TerraformVersion: *tfVer,
		})
		emitAndExit(data, err)
	default:
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "unknown state subcommand: "+args[0], false, "use import-tfstate|export-tfstate", nil))
	}
}

func emitAndExit(data any, err error) {
	var env protocol.Envelope
	code := 0
	if err != nil {
		env = protocol.Fail(err)
		code = 1
	} else {
		env = protocol.OK(data)
	}
	b, _ := env.MarshalPretty()
	fmt.Println(string(b))
	os.Exit(code)
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func handleUI(ctx context.Context, eng *tx.Engine, args []string) {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8080", "HTTP bind address for Mission Control UI")
	pollMs := fs.Int("poll-ms", 250, "Cross-process audit log tail interval in milliseconds")
	_ = fs.Parse(args)

	uiSrv := ui.NewServer(eng)
	if *pollMs > 0 {
		uiSrv.PollInterval = time.Duration(*pollMs) * time.Millisecond
	}
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           uiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shCtx)
	}()

	fmt.Fprintf(os.Stderr, "substate Mission Control listening on http://%s (Ctrl+C to stop)\n", *addr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		emitAndExit(nil, err)
	}
}

func handleWatch(ctx context.Context, eng *tx.Engine, args []string) {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	afterSeq := fs.Int64("after-seq", 0, "Start streaming events strictly after this sequence number")
	asJSON := fs.Bool("json", false, "Emit NDJSON event objects instead of human-readable lines")
	intervalMs := fs.Int("interval-ms", 250, "Polling interval in milliseconds")
	once := fs.Bool("once", false, "Print currently available events and exit")
	_ = fs.Parse(args)

	lastSeq := *afterSeq
	printEvent := func(ev store.AuditEvent) {
		if *asJSON {
			b, _ := json.Marshal(ev)
			fmt.Println(string(b))
			return
		}
		ts := time.Unix(ev.Timestamp, 0).Format("15:04:05")
		actor := ev.Actor
		if actor == "" {
			actor = "-"
		}
		tier := ""
		if ev.RiskTier != "" {
			tier = " [" + ev.RiskTier + "]"
		}
		fmt.Printf("#%-5d %s %-20s %-18s%s %s\n", ev.Seq, ts, ev.Kind, actor, tier, ev.Summary)
	}

	drain := func() error {
		for {
			evs, err := eng.Store.ListAuditEventsSince(ctx, lastSeq, 100)
			if err != nil {
				return err
			}
			for _, ev := range evs {
				if ev.Seq <= lastSeq {
					continue
				}
				printEvent(ev)
				lastSeq = ev.Seq
			}
			if len(evs) < 100 {
				return nil
			}
		}
	}

	if err := drain(); err != nil {
		emitAndExit(nil, err)
	}
	if *once {
		return
	}

	interval := time.Duration(*intervalMs) * time.Millisecond
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := drain(); err != nil {
				fmt.Fprintf(os.Stderr, "watch error: %v\n", err)
			}
		}
	}
}

func printUsage() {
	fmt.Print(`substate v2 — Agent-Native Transactional Infrastructure Graph Engine

Usage:
  substate [--db <dsn>] [--provider-mode memory|grpc] [--provider-bin key=/path] [--provider-config key={...}] <command> ...

Commands:
  mcp        [--ui-addr 127.0.0.1:8080]     Run native stdio JSON-RPC 2.0 MCP server (36 tools)
  ui         [--addr 127.0.0.1:8080]        Launch real-time Mission Control web UI (SSE + approvals + freeze)
  watch      [--after-seq 0] [--json]       Stream live sensitive-masked agent activity in the terminal
  schema     list|describe|validate         Introspect & validate against live provider schemas
  graph      query|neighbors|impact|annotate  Query bounded subgraphs, blast radius, and memory
  claim      acquire|release|list           Pre-edit advisory subgraph claims for multi-agent sync
  policy     set|list                       Manage non-overridable DB-enforced capability policies
  tx         begin|patch|patch-where|rebase|simulate|approve|commit|abort|rollback  CoW transactions
  blueprint  register|list|describe|instances|instantiate|reconfigure|upgrade|destroy  Native & tfmodule Blueprints
  drift      ingest|list|resolve            Causal Drift Triage & dual REVERT/ADOPT CoW proposals
  hcl        import|import-tfjson|export    Bidirectional HCL2 & evaluated tofu/terraform JSON bridge
  state      import-tfstate|export-tfstate  Zero-recreate tfstate v4 onboarding & lossless rollback export
  locks                                     List active fenced subgraph leases
`)
}
