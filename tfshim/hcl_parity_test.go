package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHCLParityTier1LockfileOptionalValidationOverridesStdlib(t *testing.T) {
	dir := t.TempDir()

	// Write helper template + fileset files.
	if err := os.MkdirAll(filepath.Join(dir, "templates", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "templates", "policy.tftpl"), []byte("hello-${upper(name)}-%{ for item in items }${item},%{ endfor }"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "templates", "nested", "a.txt"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "templates", "nested", "b.txt"), []byte("beta"), 0o644); err != nil {
		t.Fatal(err)
	}

	// `.terraform.lock.hcl` pins exact version 6.88.1 overriding `~> 6.0`.
	lockfile := `
provider "registry.opentofu.org/hashicorp/aws" {
  version = "6.88.1"
}
`
	if err := os.WriteFile(filepath.Join(dir, ".terraform.lock.hcl"), []byte(lockfile), 0o644); err != nil {
		t.Fatal(err)
	}

	mainTF := `
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "cfg" {
  type = object({
    name  = string
    tier  = optional(string, "gold")
    ports = optional(list(number), [80, 443])
  })
  default = {
    name = "demo"
  }
  nullable = false
  validation {
    condition     = length(var.cfg.name) >= 3
    error_message = "name must be at least 3 chars"
  }
}

variable "secret_note" {
  type      = string
  default   = "top-secret"
  sensitive = true
}

locals {
  rendered   = templatefile("${path.module}/templates/policy.tftpl", { name = var.cfg.name, items = ["x", "y"] })
  inline_tpl = templatestring("tier=$${tier}", { tier = var.cfg.tier })
  parsed_yml = yamldecode("env: prod\nreplicas: 3\n")
  yml_out    = yamlencode({ a = 1 })
  files      = sort(tolist(fileset("${path.module}/templates", "**/*.txt")))
  cidrs      = cidrsubnets("10.0.0.0/16", 8, 8)
  port_sum   = sum(var.cfg.ports)
  idx_443    = index(var.cfg.ports, 443)
  u5         = uuidv5("dns", "substate.example.com")
  enc_url    = urlencode("a b/c")
  dec_url    = urldecode(urlencode("a b/c"))
  tcmp       = timecmp("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z")
  was_sens   = issensitive(var.secret_note)
  plain_note = nonsensitive(var.secret_note)
}

resource "aws_s3_bucket" "demo" {
  bucket = "original-bucket"
  tags = {
    Tier      = var.cfg.tier
    Rendered  = local.rendered
    InlineTpl = local.inline_tpl
    YamlEnv   = local.parsed_yml.env
    Files     = join(",", local.files)
    Cidr1     = local.cidrs[1]
    PortSum   = tostring(local.port_sum)
    Idx443    = tostring(local.idx_443)
    UuidV5    = local.u5
    DecUrl    = local.dec_url
    TimeCmp   = tostring(local.tcmp)
    WasSens   = tostring(local.was_sens)
    Note      = local.plain_note
    FileHash  = filesha256("${path.module}/templates/nested/a.txt")
  }
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(mainTF), 0o644); err != nil {
		t.Fatal(err)
	}

	// `override.tf` overrides `bucket` on `aws_s3_bucket.demo`.
	overrideTF := `
resource "aws_s3_bucket" "demo" {
  bucket = "overridden-bucket"
}
`
	if err := os.WriteFile(filepath.Join(dir, "override.tf"), []byte(overrideTF), 0o644); err != nil {
		t.Fatal(err)
	}

	raw, count, err := CompileHCLDir(CompileHCLParams{
		Dir:       dir,
		AccountID: "111122223333",
		Region:    "eu-north-1",
	})
	if err != nil {
		t.Fatalf("CompileHCLDir failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 node, got %d", count)
	}

	var doc irDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal IR: %v", err)
	}
	prov := doc.Providers["aws:111122223333"]
	if prov.Version != "6.88.1" {
		t.Fatalf("expected lockfile-pinned version 6.88.1, got %q", prov.Version)
	}

	n := doc.Nodes[0]
	if n.Config["bucket"] != "overridden-bucket" {
		t.Fatalf("expected override.tf bucket='overridden-bucket', got %#v", n.Config["bucket"])
	}
	tags := n.Config["tags"].(map[string]any)
	checks := map[string]string{
		"Tier":      "gold",
		"Rendered":  "hello-DEMO-x,y,",
		"InlineTpl": "tier=gold",
		"YamlEnv":   "prod",
		"Files":     "nested/a.txt,nested/b.txt",
		"Cidr1":     "10.0.1.0/24",
		"PortSum":   "523",
		"Idx443":    "1",
		"DecUrl":    "a b/c",
		"TimeCmp":   "-1",
		"WasSens":   "true",
		"Note":      "top-secret",
	}
	for k, want := range checks {
		if got, _ := tags[k].(string); got != want {
			t.Errorf("tag %q = %q, want %q", k, got, want)
		}
	}
	if len(tags["UuidV5"].(string)) != 36 {
		t.Errorf("expected UUIDv5 length 36, got %q", tags["UuidV5"])
	}
	if len(tags["FileHash"].(string)) != 64 {
		t.Errorf("expected SHA256 hex length 64, got %q", tags["FileHash"])
	}

	// Verify variable validation rejects invalid input.
	_, _, verr := CompileHCLDir(CompileHCLParams{
		Dir:       dir,
		AccountID: "111122223333",
		Region:    "eu-north-1",
		Vars:      map[string]string{"cfg": `{"name":"x"}`},
	})
	if verr == nil || !strings.Contains(verr.Error(), "name must be at least 3 chars") {
		t.Fatalf("expected variable validation failure, got: %v", verr)
	}
}

func TestHCLParityTier1LifecycleMovedImportRemovedChecks(t *testing.T) {
	dir := t.TempDir()
	tf := `
resource "aws_s3_bucket" "trigger" {
  bucket = "trig-bucket"
}

resource "aws_s3_bucket" "app" {
  bucket = "app-bucket"
  lifecycle {
    prevent_destroy       = true
    create_before_destroy = true
    ignore_changes        = [tags, tags["Owner"]]
    replace_triggered_by  = [aws_s3_bucket.trigger]
    precondition {
      condition     = true
      error_message = "must be true"
    }
    postcondition {
      condition     = self.bucket == "app-bucket"
      error_message = "bucket name mismatch"
    }
  }
}

moved {
  from = aws_s3_bucket.legacy
  to   = aws_s3_bucket.app
}

import {
  to = aws_s3_bucket.app
  id = "app-bucket"
}

removed {
  from = aws_s3_bucket.old_unmanaged
  lifecycle {
    destroy = false
  }
}

check "bucket_health" {
  assert {
    condition     = aws_s3_bucket.app.bucket == "app-bucket"
    error_message = "check failed"
  }
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(tf), 0o644); err != nil {
		t.Fatal(err)
	}
	raw, _, err := CompileHCLDir(CompileHCLParams{Dir: dir, AccountID: "111122223333", Region: "eu-north-1"})
	if err != nil {
		t.Fatalf("CompileHCLDir failed: %v", err)
	}
	var doc irDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(doc.Moves) != 1 || doc.Moves[0].From != "aws_s3_bucket.legacy" || doc.Moves[0].To != "aws_s3_bucket.app" {
		t.Fatalf("unexpected moves: %+v", doc.Moves)
	}
	if len(doc.Imports) != 1 || doc.Imports[0].To != "aws_s3_bucket.app" || doc.Imports[0].ID != "app-bucket" {
		t.Fatalf("unexpected imports: %+v", doc.Imports)
	}
	if len(doc.Removed) != 1 || doc.Removed[0].From != "aws_s3_bucket.old_unmanaged" || doc.Removed[0].Destroy {
		t.Fatalf("unexpected removed: %+v", doc.Removed)
	}
	if len(doc.Checks) != 1 || doc.Checks[0].Name != "bucket_health" || len(doc.Checks[0].Assertions) != 1 {
		t.Fatalf("unexpected checks: %+v", doc.Checks)
	}

	var appNode *irNode
	for i := range doc.Nodes {
		if doc.Nodes[i].ID == "aws_s3_bucket.app" {
			appNode = &doc.Nodes[i]
		}
	}
	if appNode == nil || appNode.Lifecycle == nil {
		t.Fatalf("expected lifecycle on aws_s3_bucket.app")
	}
	lc := appNode.Lifecycle
	if !lc.PreventDestroy || !lc.CreateBeforeDestroy {
		t.Fatalf("expected prevent_destroy & create_before_destroy true: %+v", lc)
	}
	if len(lc.IgnoreChanges) != 2 || len(lc.ReplaceTriggeredBy) != 1 || lc.ReplaceTriggeredBy[0] != "aws_s3_bucket.trigger" {
		t.Fatalf("unexpected ignore_changes/replace_triggered_by: %+v", lc)
	}
	if len(lc.Preconditions) != 1 || len(lc.Postconditions) != 1 {
		t.Fatalf("expected 1 precondition & 1 postcondition: %+v", lc)
	}
}

func TestHCLParityTier2LocalGitModuleAndTwoPhaseDataForEach(t *testing.T) {
	// 1. Create a real local git repository with a `modules/bucket` subdirectory.
	repoDir := t.TempDir()
	subDir := filepath.Join(repoDir, "modules", "bucket")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	modTF := `
variable "name" { type = string }
resource "aws_s3_bucket" "this" {
  bucket = var.name
}
`
	if err := os.WriteFile(filepath.Join(subDir, "main.tf"), []byte(modTF), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	runGit("init")
	runGit("add", ".")
	runGit("commit", "-m", "init module")

	// 2. Root HCL consumes remote git module with `//subdir` AND data-driven `for_each`.
	rootDir := t.TempDir()
	rootTF := `
data "aws_availability_zones" "available" {
  state = "available"
}

module "remote_bucket" {
  source = "git::file://` + repoDir + `//modules/bucket"
  name   = "fetched-from-git"
}

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "pub" {
  for_each          = toset(data.aws_availability_zones.available.names)
  vpc_id            = aws_vpc.main.id
  availability_zone = each.key
  cidr_block        = "10.0.1.0/24"
}
`
	if err := os.WriteFile(filepath.Join(rootDir, "main.tf"), []byte(rootTF), 0o644); err != nil {
		t.Fatal(err)
	}

	// Pass 1 (no DataStates): succeeds and reports `needs_data = ["data.aws_availability_zones.available"]`.
	raw1, _, err := CompileHCLDir(CompileHCLParams{Dir: rootDir, AccountID: "111122223333", Region: "eu-north-1"})
	if err != nil {
		t.Fatalf("Pass 1 CompileHCLDir failed: %v", err)
	}
	var doc1 irDocument
	if err := json.Unmarshal(raw1, &doc1); err != nil {
		t.Fatal(err)
	}
	if len(doc1.NeedsData) != 1 || doc1.NeedsData[0] != "data.aws_availability_zones.available" {
		t.Fatalf("expected needs_data=[data.aws_availability_zones.available], got %+v", doc1.NeedsData)
	}

	// Pass 2 (with concrete DataStates): expands both AZ subnets AND the fetched git module!
	raw2, _, err := CompileHCLDir(CompileHCLParams{
		Dir:       rootDir,
		AccountID: "111122223333",
		Region:    "eu-north-1",
		DataStates: map[string]any{
			"data.aws_availability_zones.available": map[string]any{
				"id":    "eu-north-1",
				"names": []any{"eu-north-1a", "eu-north-1b"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Pass 2 CompileHCLDir failed: %v", err)
	}
	var doc2 irDocument
	if err := json.Unmarshal(raw2, &doc2); err != nil {
		t.Fatal(err)
	}
	if len(doc2.NeedsData) != 0 {
		t.Fatalf("expected 0 needs_data on Pass 2, got %+v", doc2.NeedsData)
	}
	ids := map[string]bool{}
	for _, n := range doc2.Nodes {
		ids[n.ID] = true
	}
	for _, want := range []string{
		"module.remote_bucket.aws_s3_bucket.this",
		`aws_subnet.pub["eu-north-1a"]`,
		`aws_subnet.pub["eu-north-1b"]`,
	} {
		if !ids[want] {
			t.Errorf("expected node %q in Pass 2 IR, got %v", want, ids)
		}
	}
}

func buildTestProvider(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "testprovider")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/testprovider")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build testprovider: %v\n%s", err, string(out))
	}
	return bin
}

func TestHCLParityTier3DeferredExprProviderFuncsAndEphemeral(t *testing.T) {
	bin := buildTestProvider(t)
	dir := t.TempDir()
	tf := `
variable "env" {
  default = "prod"
}

ephemeral "aws_ephemeral_token" "tok" {
  scope = var.env
}

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_s3_bucket" "base" {
  bucket = "my-base-bucket"
  tags = {
    Base = "yes"
  }
}

resource "aws_s3_bucket" "derived" {
  bucket = upper(aws_s3_bucket.base.bucket)
  tags = merge(aws_s3_bucket.base.tags, {
    SubnetCidr = cidrsubnet(aws_vpc.main.cidr_block, 8, 2)
    Service    = provider::aws::arn_parse(aws_s3_bucket.base.arn).service
    Joined     = provider::aws::tag_join("env", var.env)
    SecretTok  = ephemeral.aws_ephemeral_token.tok.token
  })
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(tf), 0o644); err != nil {
		t.Fatal(err)
	}
	raw, _, err := CompileHCLDir(CompileHCLParams{
		Dir:         dir,
		ProviderBin: bin,
		AccountID:   "111122223333",
		Region:      "eu-north-1",
	})
	if err != nil {
		t.Fatalf("CompileHCLDir failed: %v", err)
	}
	var doc irDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	var derived *irNode
	var hasEphemeral bool
	for i := range doc.Nodes {
		if doc.Nodes[i].ID == "ephemeral.aws_ephemeral_token.tok" && doc.Nodes[i].Kind == "ephemeral" {
			hasEphemeral = true
		}
		if doc.Nodes[i].ID == "aws_s3_bucket.derived" {
			derived = &doc.Nodes[i]
		}
	}
	if !hasEphemeral {
		t.Fatalf("expected ephemeral.aws_ephemeral_token.tok node with kind=ephemeral")
	}
	if derived == nil {
		t.Fatalf("expected aws_s3_bucket.derived node")
	}
	// Verify `bucket` and `tags` became `$hcl_expr` objects.
	bucketExprObj, ok := derived.Config["bucket"].(map[string]any)
	if !ok || bucketExprObj["$hcl_expr"] == nil {
		t.Fatalf("expected deferred $hcl_expr for upper(bucket), got %#v", derived.Config["bucket"])
	}
	tagsExprObj, ok := derived.Config["tags"].(map[string]any)
	if !ok || tagsExprObj["$hcl_expr"] == nil {
		t.Fatalf("expected deferred $hcl_expr for merge(tags, ...), got %#v", derived.Config["tags"])
	}

	// Test live `provider.call_function`, `ephemeral.open`/`close`, and `hcl.eval` on BOTH protocol v5 & v6!
	for _, proto := range []string{"5", "6"} {
		t.Run("protocol_v"+proto, func(t *testing.T) {
			pool := NewProviderPool()
			defer pool.CloseAll(context.Background())

			ctx := context.Background()
			if _, err := pool.Open(ctx, OpenParams{
				ProviderKey: "aws:111122223333",
				BinaryPath:  bin,
				Args:        []string{"-protocol", proto},
				Config:      map[string]any{"region": "eu-north-1"},
			}); err != nil {
				t.Fatalf("Open v%s failed: %v", proto, err)
			}

			// 1. Ephemeral open & close.
			ephRes, err := pool.EphemeralOpen(ctx, EphemeralOpenParams{
				ProviderKey: "aws:111122223333",
				TypeName:    "aws_ephemeral_token",
				Config:      map[string]any{"scope": "prod"},
			})
			if err != nil {
				t.Fatalf("EphemeralOpen v%s failed: %v", proto, err)
			}
			ephMap := ephRes.Result.(map[string]any)
			if ephMap["token"] != "ephemeral-secret-prod" {
				t.Fatalf("unexpected ephemeral token: %#v", ephMap)
			}
			if _, err := pool.EphemeralClose(ctx, EphemeralCloseParams{
				ProviderKey: "aws:111122223333",
				TypeName:    "aws_ephemeral_token",
				Private:     ephRes.Private,
			}); err != nil {
				t.Fatalf("EphemeralClose v%s failed: %v", proto, err)
			}

			// 2. Evaluate deferred `tags` expression via `EvalDeferredHCL` with live upstream states + provider::* functions!
			evalBytes, _ := json.Marshal(tagsExprObj)
			var evalP HCLEvalParams
			_ = json.Unmarshal(evalBytes, &evalP)
			evalP.Expr = tagsExprObj["$hcl_expr"].(string)
			evalP.NodeStates = map[string]any{
				"aws_vpc.main": map[string]any{
					"cidr_block": "10.0.0.0/16",
				},
				"aws_s3_bucket.base": map[string]any{
					"bucket": "my-base-bucket",
					"arn":    "arn:aws:s3:::my-base-bucket",
					"tags":   map[string]any{"Base": "yes"},
				},
				"ephemeral.aws_ephemeral_token.tok": ephMap,
			}
			evalRes, err := EvalDeferredHCL(ctx, pool, evalP)
			if err != nil {
				t.Fatalf("EvalDeferredHCL v%s failed: %v", proto, err)
			}
			outTags, ok := evalRes.Value.(map[string]any)
			if !ok {
				t.Fatalf("expected map from EvalDeferredHCL, got %#v", evalRes.Value)
			}
			if outTags["Base"] != "yes" || outTags["SubnetCidr"] != "10.0.2.0/24" ||
				outTags["Service"] != "s3" || outTags["Joined"] != "env::prod" ||
				outTags["SecretTok"] != "ephemeral-secret-prod" {
				t.Fatalf("unexpected EvalDeferredHCL result v%s: %#v", proto, outTags)
			}

			// 3. Verify `$unknown` propagation through `EvalDeferredHCL` during plan!
			evalP.NodeStates["aws_s3_bucket.base"] = map[string]any{
				"bucket": map[string]any{"$unknown": true},
				"arn":    map[string]any{"$unknown": true},
				"tags":   map[string]any{"Base": "yes"},
			}
			unkRes, err := EvalDeferredHCL(ctx, pool, evalP)
			if err != nil {
				t.Fatalf("EvalDeferredHCL unknown propagation v%s failed: %v", proto, err)
			}
			if !unkRes.Unknown && !IsUnknownSentinel(unkRes.Value) {
				// Inner fields may carry $unknown even when outer map is known.
				m, _ := unkRes.Value.(map[string]any)
				if !IsUnknownSentinel(m["Service"]) {
					t.Fatalf("expected unknown Service when arn is $unknown, got %#v", unkRes.Value)
				}
			}
		})
	}
}

func TestHCLStrictUnknownBlocksAndLifecycleDiagnostics(t *testing.T) {
	// 1. Unrecognized top-level block must fail loudly with fallback guidance.
	dir1 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir1, "main.tf"), []byte(`
action "aws_lambda_invoke" "notify" {
  config {
    function_name = "demo"
  }
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := CompileHCLDir(CompileHCLParams{Dir: dir1})
	if err == nil {
		t.Fatal("expected error for unsupported top-level block 'action', got nil")
	}
	if !strings.Contains(err.Error(), "Unsupported block type") || !strings.Contains(err.Error(), "SUBSTATE_HCL_COMPILER") {
		t.Fatalf("expected actionable Unsupported block type + SUBSTATE_HCL_COMPILER hint, got: %v", err)
	}

	// 2. Unrecognized lifecycle attribute must fail loudly instead of being silently ignored.
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, "main.tf"), []byte(`
resource "aws_s3_bucket" "b" {
  bucket = "demo-strict-lifecycle"
  lifecycle {
    future_flag = true
  }
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err = CompileHCLDir(CompileHCLParams{Dir: dir2})
	if err == nil {
		t.Fatal("expected error for unsupported lifecycle argument 'future_flag', got nil")
	}
	if !strings.Contains(err.Error(), "Unsupported argument") || !strings.Contains(err.Error(), "SUBSTATE_HCL_COMPILER") {
		t.Fatalf("expected actionable Unsupported argument + SUBSTATE_HCL_COMPILER hint, got: %v", err)
	}
}

