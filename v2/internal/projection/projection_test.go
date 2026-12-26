package projection

import (
	"context"
	"strings"
	"testing"

	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

func TestHCL2BidirectionalRoundTripAndSecretParameterization(t *testing.T) {
	ctx := context.Background()

	st1, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite 1: %v", err)
	}
	defer st1.Close()
	eng1 := tx.NewEngine(st1, provider.NewMemoryManager())

	const inputHCL = `
variable "env" {
  default = "prod"
}

locals {
  vpc_cidr = "10.42.0.0/16"
}

resource "aws_vpc" "main" {
  cidr_block = local.vpc_cidr
  tags = {
    env = var.env
  }
}

resource "aws_subnet" "app" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.42.1.0/24"
}

resource "aws_db_instance" "orders" {
  identifier          = "orders-${var.env}"
  engine              = "postgres"
  instance_class      = "db.t4g.micro"
  password            = "TopSecretDbPass!42"
  subnet_id           = aws_subnet.app.id
  publicly_accessible = false
}
`

	imp, err := ImportIntoBranch(ctx, eng1, ImportReq{
		AgentID:    "agent-git",
		HCLContent: inputHCL,
		AccountID:  "111122223333",
		Region:     "eu-north-1",
	})
	if err != nil {
		t.Fatalf("import hcl: %v", err)
	}
	if imp.ParsedCount != 3 || imp.PatchesApplied != 3 {
		t.Fatalf("unexpected import counts: %+v", imp)
	}

	sim, err := eng1.Simulate(ctx, tx.SimulateReq{TxID: imp.TxID})
	if err != nil {
		t.Fatalf("simulate imported branch: %v", err)
	}
	if sim.Summary["CREATE"] != 3 || len(sim.Waves) != 3 {
		t.Fatalf("expected 3 CREATE actions in 3 waves (vpc -> subnet -> rds), got summary=%v waves=%v", sim.Summary, sim.Waves)
	}
	if _, err := eng1.Commit(ctx, tx.CommitReq{
		TxID:           imp.TxID,
		PlanDigest:     sim.PlanDigest,
		IdempotencyKey: "k-hcl-roundtrip-1",
	}); err != nil {
		t.Fatalf("commit imported branch: %v", err)
	}

	// Export back to deterministic HCL2!
	exp, err := ExportHCL(ctx, eng1, ExportReq{})
	if err != nil {
		t.Fatalf("export hcl: %v", err)
	}
	if exp.NodeCount != 3 {
		t.Fatalf("expected 3 exported nodes, got %d", exp.NodeCount)
	}
	// Secret plaintext MUST NEVER appear in exported .tf!
	if strings.Contains(exp.HCL, "TopSecretDbPass!42") {
		t.Fatalf("SECRET LEAKED into exported HCL2:\n%s", exp.HCL)
	}
	if !strings.Contains(exp.HCL, "vpc_id = aws_vpc.main.id") {
		t.Fatalf("expected native HCL traversal for $ref in exported HCL:\n%s", exp.HCL)
	}
	if !strings.Contains(exp.HCL, "var.aws_db_instance_orders_password") {
		t.Fatalf("expected sensitive attribute parameterized as variable in exported HCL:\n%s", exp.HCL)
	}

	// Re-import the exported HCL2 into a fresh GraphStore and verify clean 3-wave plan!
	st2, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite 2: %v", err)
	}
	defer st2.Close()
	eng2 := tx.NewEngine(st2, provider.NewMemoryManager())

	imp2, err := ImportIntoBranch(ctx, eng2, ImportReq{
		AgentID:    "agent-git-2",
		HCLContent: exp.HCL,
		AccountID:  "111122223333",
		Region:     "eu-north-1",
		Variables:  map[string]any{"aws_db_instance_orders_password": "RotatedPass!99"},
	})
	if err != nil {
		t.Fatalf("re-import exported hcl: %v\nHCL:\n%s", err, exp.HCL)
	}
	sim2, err := eng2.Simulate(ctx, tx.SimulateReq{TxID: imp2.TxID})
	if err != nil {
		t.Fatalf("simulate re-imported branch: %v", err)
	}
	if sim2.Summary["CREATE"] != 3 || len(sim2.Waves) != 3 {
		t.Fatalf("expected identical 3-wave DAG on re-import, got summary=%v waves=%v", sim2.Summary, sim2.Waves)
	}
}
