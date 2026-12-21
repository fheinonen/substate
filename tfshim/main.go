package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/zclconf/go-cty/cty"
)

type ctyTypeAlias = cty.Type

func defaultRpcTimeout() time.Duration {
	if raw := os.Getenv("SUBSTATE_RPC_TIMEOUT_SEC"); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
			return time.Duration(sec) * time.Second
		}
	}
	return 300 * time.Second
}

type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type RPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

type Server struct {
	pool           *ProviderPool
	writeMu        sync.Mutex
	out            io.Writer
	sem            chan struct{}
	closePoolOnEOF bool
	rpcTimeout     time.Duration
}

func NewServer(out io.Writer) *Server {
	return NewServerWithPool(NewProviderPool(), out, true)
}

func NewServerWithPool(pool *ProviderPool, out io.Writer, closePoolOnEOF bool) *Server {
	return &Server{
		pool:           pool,
		out:            out,
		sem:            make(chan struct{}, 128),
		closePoolOnEOF: closePoolOnEOF,
		rpcTimeout:     defaultRpcTimeout(),
	}
}

func (s *Server) writeResponse(resp RPCResponse) {
	resp.JSONRPC = "2.0"
	data, err := json.Marshal(resp)
	if err != nil {
		fallback, _ := json.Marshal(RPCResponse{
			JSONRPC: "2.0",
			ID:      resp.ID,
			Error:   &RPCError{Code: -32603, Message: fmt.Sprintf("marshal response: %v", err)},
		})
		data = fallback
	}
	data = append(data, '\n')
	s.writeMu.Lock()
	_, _ = s.out.Write(data)
	s.writeMu.Unlock()
}

func decodeParams[T any](raw json.RawMessage, dst *T) error {
	if len(raw) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(dst)
}

func (s *Server) handleRequest(ctx context.Context, req RPCRequest) {
	if s.rpcTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.rpcTimeout)
		defer cancel()
	}

	var (
		res any
		err error
	)

	switch req.Method {
	case "provider.open":
		var p OpenParams
		if err = decodeParams(req.Params, &p); err == nil {
			res, err = s.pool.Open(ctx, p)
		}
	case "resource.read":
		var p ResourceReadParams
		if err = decodeParams(req.Params, &p); err == nil {
			res, err = s.pool.ResourceRead(ctx, p)
		}
	case "resource.plan":
		var p ResourcePlanParams
		if err = decodeParams(req.Params, &p); err == nil {
			// Check whether proposed_new_state was explicitly supplied in params JSON.
			var rawMap map[string]json.RawMessage
			if uErr := json.Unmarshal(req.Params, &rawMap); uErr == nil {
				if _, exists := rawMap["proposed_new_state"]; exists {
					p.HasProposed = true
				}
			}
			res, err = s.pool.ResourcePlan(ctx, p)
		}
	case "resource.apply":
		var p ResourceApplyParams
		if err = decodeParams(req.Params, &p); err == nil {
			res, err = s.pool.ResourceApply(ctx, p)
		}
	case "data.read":
		var p DataReadParams
		if err = decodeParams(req.Params, &p); err == nil {
			res, err = s.pool.DataRead(ctx, p)
		}
	case "provider.call_function":
		var p ProviderCallFunctionParams
		if err = decodeParams(req.Params, &p); err == nil {
			res, err = s.pool.CallProviderFunction(ctx, p)
		}
	case "ephemeral.open":
		var p EphemeralOpenParams
		if err = decodeParams(req.Params, &p); err == nil {
			res, err = s.pool.EphemeralOpen(ctx, p)
		}
	case "ephemeral.close":
		var p EphemeralCloseParams
		if err = decodeParams(req.Params, &p); err == nil {
			res, err = s.pool.EphemeralClose(ctx, p)
		}
	case "provider.close":
		var p CloseParams
		if err = decodeParams(req.Params, &p); err == nil {
			res, err = s.pool.Close(ctx, p)
		}
	case "provider.schema_pkl":
		var p SchemaPklParams
		if err = decodeParams(req.Params, &p); err == nil {
			res, err = s.pool.SchemaPkl(ctx, p)
		}
	case "hcl.compile":
		var p CompileHCLParams
		if err = decodeParams(req.Params, &p); err == nil {
			var raw []byte
			var count int
			raw, count, err = CompileHCLDir(p)
			if err == nil {
				res = &CompileHCLResult{IRJSON: string(raw), NodeCount: count}
			}
		}
	case "hcl.eval":
		var p HCLEvalParams
		if err = decodeParams(req.Params, &p); err == nil {
			res, err = EvalDeferredHCL(ctx, s.pool, p)
		}
	default:
		s.writeResponse(RPCResponse{
			ID:    req.ID,
			Error: &RPCError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		})
		return
	}

	if err != nil {
		s.writeResponse(RPCResponse{
			ID:    req.ID,
			Error: &RPCError{Code: -32000, Message: err.Error()},
		})
		return
	}
	s.writeResponse(RPCResponse{
		ID:     req.ID,
		Result: res,
	})
}

func (s *Server) Serve(ctx context.Context, in io.Reader) error {
	scanner := bufio.NewScanner(in)
	// Allow up to 64 MiB JSON-RPC payloads for large provider states.
	scanner.Buffer(make([]byte, 64*1024), 64*1024*1024)

	var wg sync.WaitGroup
	defer func() {
		wg.Wait()
		if s.closePoolOnEOF {
			s.pool.CloseAll(context.Background())
		}
	}()

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req RPCRequest
		if err := json.Unmarshal(line, &req); err != nil {
			s.writeResponse(RPCResponse{
				ID:    json.RawMessage("null"),
				Error: &RPCError{Code: -32700, Message: fmt.Sprintf("parse error: %v", err)},
			})
			continue
		}

		// Execute provider.open and provider.close sequentially on the same key via pool mutex;
		// all resource/data calls multiplex concurrently across goroutines.
		s.sem <- struct{}{}
		wg.Add(1)
		go func(r RPCRequest) {
			defer wg.Done()
			defer func() { <-s.sem }()
			s.handleRequest(ctx, r)
		}(req)
	}
	return scanner.Err()
}

func serveUnixDaemon(ctx context.Context, sockPath string, pool *ProviderPool, rpcTimeout time.Duration) error {
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", sockPath, err)
	}
	_ = os.Chmod(sockPath, 0o600)
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		pool.CloseAll(context.Background())
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	fmt.Fprintf(os.Stderr, "tfshim warm daemon listening on unix://%s (max_open_providers=%d, rpc_timeout=%s)\n", sockPath, pool.maxOpen, rpcTimeout)

	var connWG sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			continue
		}
		connWG.Add(1)
		go func(c net.Conn) {
			defer connWG.Done()
			defer c.Close()
			srv := NewServerWithPool(pool, c, false)
			srv.rpcTimeout = rpcTimeout
			_ = srv.Serve(ctx, c)
		}(conn)
	}
	connWG.Wait()
	return nil
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return fmt.Sprint([]string(*s)) }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	listenSock := flag.String("listen", "", "Listen on a Unix domain socket path as a warm shared provider daemon")
	rpcTimeoutSec := flag.Int("rpc-timeout", int(defaultRpcTimeout()/time.Second), "Per-RPC timeout in seconds (0 = unlimited)")
	listHCLFuncs := flag.Bool("list-hcl-funcs", false, "Print sorted JSON list of built-in HCL2 stdlib functions and exit")
	compileHCL := flag.String("compile-hcl", "", "Compile an HCL2 directory directly to Graph IR v1 JSON on stdout")
	hclProvider := flag.String("provider", "", "Provider binary path for --compile-hcl")
	hclProviderKey := flag.String("provider-key", "", "Provider key for --compile-hcl (default: aws:<account>)")
	hclAccount := flag.String("account", "111122223333", "AWS account ID for --compile-hcl")
	hclRegion := flag.String("region", "eu-north-1", "Default AWS region for --compile-hcl")
	hclS3PathStyle := flag.Bool("s3-path-style", false, "Set s3_use_path_style=true in provider config for --compile-hcl")
	hclDataStatesFile := flag.String("data-states", "", "Path to JSON file mapping data node IDs to resolved states for two-phase compilation")
	var hclVars stringSliceFlag
	var hclVarFiles stringSliceFlag
	var hclProviderMaps stringSliceFlag
	flag.Var(&hclVars, "var", "Repeatable key=value variable override for --compile-hcl")
	flag.Var(&hclVarFiles, "var-file", "Repeatable .tfvars file for --compile-hcl")
	flag.Var(&hclProviderMaps, "provider-map", "Repeatable <local_name>=<binary_path> override for --compile-hcl")
	flag.Parse()

	if *listHCLFuncs {
		enc, _ := json.Marshal(ListHCLFunctions())
		_, _ = os.Stdout.Write(append(enc, '\n'))
		return
	}

	if *compileHCL != "" {
		varsMap := make(map[string]string, len(hclVars))
		for _, kv := range hclVars {
			if idx := bytes.IndexByte([]byte(kv), '='); idx > 0 {
				varsMap[kv[:idx]] = kv[idx+1:]
			}
		}
		provBins := make(map[string]string, len(hclProviderMaps))
		for _, kv := range hclProviderMaps {
			if idx := bytes.IndexByte([]byte(kv), '='); idx > 0 {
				provBins[kv[:idx]] = kv[idx+1:]
			}
		}
		var dataStates map[string]any
		if *hclDataStatesFile != "" {
			if dsRaw, err := os.ReadFile(*hclDataStatesFile); err == nil && len(dsRaw) > 0 {
				dec := json.NewDecoder(bytes.NewReader(dsRaw))
				dec.UseNumber()
				_ = dec.Decode(&dataStates)
			}
		}
		raw, _, err := CompileHCLDir(CompileHCLParams{
			Dir:          *compileHCL,
			ProviderBin:  *hclProvider,
			ProviderBins: provBins,
			ProviderKey:  *hclProviderKey,
			AccountID:    *hclAccount,
			Region:       *hclRegion,
			S3PathStyle:  *hclS3PathStyle,
			Vars:         varsMap,
			VarFiles:     hclVarFiles,
			DataStates:   dataStates,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "tfshim hcl compile error: %v\n", err)
			os.Exit(1)
		}
		_, _ = os.Stdout.Write(raw)
		return
	}

	rpcTimeout := time.Duration(*rpcTimeoutSec) * time.Second

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if *listenSock != "" {
		pool := NewProviderPool()
		if err := serveUnixDaemon(ctx, *listenSock, pool, rpcTimeout); err != nil {
			fmt.Fprintf(os.Stderr, "tfshim daemon error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	srv := NewServer(os.Stdout)
	srv.rpcTimeout = rpcTimeout
	go func() {
		<-ctx.Done()
		srv.pool.CloseAll(context.Background())
		_ = os.Stdin.Close()
		os.Exit(0)
	}()

	if err := srv.Serve(ctx, os.Stdin); err != nil {
		if ctx.Err() != nil {
			return
		}
		fmt.Fprintf(os.Stderr, "tfshim fatal: %v\n", err)
		os.Exit(1)
	}
}
