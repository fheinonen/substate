package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/fheinonen/substate/v2/internal/mcp"
	"github.com/fheinonen/substate/v2/internal/projection"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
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
		srv := mcp.NewServer(eng)
		if err := srv.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "mcp server error: %v\n", err)
			os.Exit(1)
		}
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

	case "hcl":
		handleHCL(ctx, eng, args[1:])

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
	default:
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "unknown tx subcommand: "+args[0], false, "use begin|patch|simulate|approve|commit|abort|rollback", nil))
	}
}

func handleHCL(ctx context.Context, eng *tx.Engine, args []string) {
	if len(args) == 0 {
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "hcl subcommand required (import|export)", false, "use hcl import|export", nil))
	}
	switch args[0] {
	case "import":
		fs := flag.NewFlagSet("hcl import", flag.ExitOnError)
		path := fs.String("path", ".", "Path to .tf file or directory")
		txID := fs.String("tx", "", "Optional existing transaction ID")
		agent := fs.String("agent", "cli", "Agent ID")
		acct := fs.String("account", "", "Account ID")
		reg := fs.String("region", "", "Region")
		prune := fs.Bool("prune", false, "Delete tracked nodes absent from HCL")
		_ = fs.Parse(args[1:])
		data, err := projection.ImportIntoBranch(ctx, eng, projection.ImportReq{
			TxID: *txID, AgentID: *agent, Path: *path, AccountID: *acct, Region: *reg, PruneMissing: *prune,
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
		emitAndExit(nil, protocol.NewError(protocol.ErrInvalidArgument, "unknown hcl subcommand: "+args[0], false, "use import|export", nil))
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

func printUsage() {
	fmt.Print(`substate v2 — Agent-Native Transactional Infrastructure Graph Engine

Usage:
  substate [--db <dsn>] [--provider-mode memory|grpc] [--provider-bin key=/path] <command> ...

Commands:
  mcp                                   Run native stdio JSON-RPC 2.0 MCP server (20 tools)
  schema  list|describe|validate        Introspect & validate against live provider schemas
  graph   query|neighbors|impact|annotate  Query bounded subgraphs, blast radius, and memory
  claim   acquire|release|list          Pre-edit advisory subgraph claims for multi-agent sync
  policy  set|list                      Manage non-overridable DB-enforced capability policies
  tx      begin|patch|simulate|approve|commit|abort|rollback  CoW infrastructure transactions
  hcl     import|export                 Bidirectional HCL2 projection (with secret redaction)
  locks                                 List active fenced subgraph leases
`)
}
