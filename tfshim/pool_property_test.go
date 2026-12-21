package main

import (
	"context"
	"fmt"
	"math/rand"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func isUnavailableErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "Unavailable") || strings.Contains(msg, "EOF") || strings.Contains(msg, "connection is closing")
}

// TestProviderPoolConcurrencyProperty runs a deterministic seeded concurrent stress/property
// workload under `go test -race` verifying ProviderPool safety invariants:
//   - Singleflight Open + concurrent distinct-key Open never race or deadlock
//   - Dead/killed providers respawn transparently under concurrent ResourcePlan load
//   - Idle LRU eviction converges live instances to <= maxOpen
//   - CloseAll drains cleanly with zero leaked instances or in-flight RPC counters.
func TestProviderPoolConcurrencyProperty(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "testprovider")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/testprovider")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build testprovider: %v\n%s", err, string(out))
	}

	const maxOpen = 2
	pool := NewProviderPool()
	pool.maxOpen = maxOpen
	defer pool.CloseAll(context.Background())

	ctx := context.Background()
	keys := []string{"aws:prop-1", "aws:prop-2", "aws:prop-3", "aws:prop-4"}
	makeParams := func(pk string) OpenParams {
		return OpenParams{
			ProviderKey: pk,
			BinaryPath:  bin,
			Args:        []string{"-protocol=6"},
			Config:      map[string]any{"region": "eu-north-1"},
		}
	}

	// Pre-seed one provider so early ResourcePlan calls have savedParams available.
	if _, err := pool.Open(ctx, makeParams(keys[0])); err != nil {
		t.Fatalf("initial Open failed: %v", err)
	}

	const workers = 6
	const opsPerWorker = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers*opsPerWorker)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(4200 + workerID)))
			for step := 0; step < opsPerWorker; step++ {
				pk := keys[rng.Intn(len(keys))]
				action := rng.Intn(4)
				switch action {
				case 0, 1:
					// Concurrent Open (same key singleflight + distinct key LRU eviction).
					if _, err := pool.Open(ctx, makeParams(pk)); err != nil {
						errCh <- fmt.Errorf("worker %d step %d Open(%s): %w", workerID, step, pk, err)
						return
					}
				case 2:
					planReq := ResourcePlanParams{
						ProviderKey: pk,
						TypeName:    "aws_s3_bucket",
						PriorState:  nil,
						Config: map[string]any{
							"bucket": fmt.Sprintf("prop-bkt-%d-%d", workerID, step),
							"region": "eu-north-1",
						},
					}
					var (
						res *ResourcePlanResult
						err error
					)
					// A concurrent chaos Kill() from another worker may terminate the provider mid-RPC
					// with gRPC Unavailable; the pool must reap the dead process and recover cleanly on retry.
					for attempt := 0; attempt < 3; attempt++ {
						if _, oerr := pool.Open(ctx, makeParams(pk)); oerr != nil {
							errCh <- fmt.Errorf("worker %d step %d pre-plan Open(%s): %w", workerID, step, pk, oerr)
							return
						}
						res, err = pool.ResourcePlan(ctx, planReq)
						if err == nil {
							break
						}
						if !isUnavailableErr(err) {
							errCh <- fmt.Errorf("worker %d step %d ResourcePlan(%s) unexpected non-Unavailable error: %w", workerID, step, pk, err)
							return
						}
					}
					if err != nil {
						errCh <- fmt.Errorf("worker %d step %d ResourcePlan(%s) failed after retries: %w", workerID, step, pk, err)
						return
					}
					if res == nil || res.PlannedState == nil {
						errCh <- fmt.Errorf("worker %d step %d ResourcePlan(%s): nil planned state", workerID, step, pk)
						return
					}
				case 3:
					// Simulate an abrupt provider crash on an idle instance to test dead-provider reaping & respawn.
					pool.mu.RLock()
					inst := pool.instances[pk]
					pool.mu.RUnlock()
					if inst != nil && inst.inFlight.Load() == 0 && inst.client != nil {
						inst.client.Kill()
						time.Sleep(5 * time.Millisecond)
					}
				}
			}
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Final idle convergence check: Trigger one final Open to reap any dead processes and verify <= maxOpen.
	if _, err := pool.Open(ctx, makeParams(keys[0])); err != nil {
		t.Fatalf("final convergence Open failed: %v", err)
	}

	pool.mu.RLock()
	openCount := len(pool.instances)
	openingCount := len(pool.opening)
	for k, inst := range pool.instances {
		if inst.inFlight.Load() != 0 {
			pool.mu.RUnlock()
			t.Fatalf("provider %s leaked inFlight=%d after all workers joined", k, inst.inFlight.Load())
		}
		if !inst.isAlive() {
			pool.mu.RUnlock()
			t.Fatalf("provider %s remained dead in pool.instances after convergence", k)
		}
	}
	pool.mu.RUnlock()

	if openingCount != 0 {
		t.Fatalf("expected 0 in-flight opening entries after workers finished, got %d", openingCount)
	}
	if openCount > maxOpen {
		t.Fatalf("expected live instances <= maxOpen (%d), got %d", maxOpen, openCount)
	}

	pool.CloseAll(ctx)
	pool.mu.RLock()
	remaining := len(pool.instances)
	pool.mu.RUnlock()
	if remaining != 0 {
		t.Fatalf("expected 0 instances after CloseAll, got %d", remaining)
	}
}
