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
	"sync"
	"syscall"

	"github.com/zclconf/go-cty/cty"
)

type ctyTypeAlias = cty.Type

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

func serveUnixDaemon(ctx context.Context, sockPath string, pool *ProviderPool) error {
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

	fmt.Fprintf(os.Stderr, "tfshim warm daemon listening on unix://%s (max_open_providers=%d)\n", sockPath, pool.maxOpen)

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
			_ = srv.Serve(ctx, c)
		}(conn)
	}
	connWG.Wait()
	return nil
}

func main() {
	listenSock := flag.String("listen", "", "Listen on a Unix domain socket path as a warm shared provider daemon")
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if *listenSock != "" {
		pool := NewProviderPool()
		if err := serveUnixDaemon(ctx, *listenSock, pool); err != nil {
			fmt.Fprintf(os.Stderr, "tfshim daemon error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	srv := NewServer(os.Stdout)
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
