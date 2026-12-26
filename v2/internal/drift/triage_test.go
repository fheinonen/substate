package drift

import (
	"context"
	"testing"

	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

func TestCausalDriftTriageAutoHealSecurityAndPreserveBreakglass(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	pm := provider.NewMemoryManager()
	eng := tx.NewEngine(st, pm)

	// 1. Provision an S3 bucket (private) and a VPC.
	b, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-init", Description: "seed bucket and vpc"})
	_, _ = eng.Patch(ctx, tx.PatchReq{
		TxID: b.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_s3_bucket.data",
		AccountID: "111122223333", Region: "eu-north-1", ProviderKey: "aws", TypeName: "aws_s3_bucket",
		Config: map[string]any{"bucket": "prod-ledger-data", "acl": "private"},
	})
	_, _ = eng.Patch(ctx, tx.PatchReq{
		TxID: b.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_vpc.main",
		AccountID: "111122223333", Region: "eu-north-1", ProviderKey: "aws", TypeName: "aws_vpc",
		Config: map[string]any{"cidr_block": "10.10.0.0/16", "tags": map[string]any{"Name": "main"}},
	})
	sim, err := eng.Simulate(ctx, tx.SimulateReq{TxID: b.Branch.TxID})
	if err != nil {
		t.Fatalf("simulate: %v", err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: b.Branch.TxID, PlanDigest: sim.PlanDigest, IdempotencyKey: "k-seed"}); err != nil {
		t.Fatalf("commit: %v", err)
	}

	bNode, _ := st.GetNode(ctx, "aws_s3_bucket.data")
	vNode, _ := st.GetNode(ctx, "aws_vpc.main")
	bucketID := bNode.LiveState["id"].(string)
	vpcID := vNode.LiveState["id"].(string)

	// 2. Scenario A — SECURITY_REGRESSION: rogue CloudTrail PutBucketAcl sets acl="public-read".
	// Must be classified SECURITY_REGRESSION and AUTOMATICALLY REVERTED back to "private"!
	pm.SimulateOutOfBandDrift("aws", "aws_s3_bucket", bucketID, func(obj map[string]any) {
		obj["acl"] = "public-read"
	})
	secRes, err := IngestEvent(ctx, eng, IngestReq{
		CloudTrailEvent: map[string]any{
			"detail": map[string]any{
				"eventName": "PutBucketAcl",
				"userAgent": "aws-cli/2.15",
				"userIdentity": map[string]any{
					"arn": "arn:aws:iam::111122223333:user/rogue-script",
				},
				"requestParameters": map[string]any{
					"bucketName": bucketID,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest security drift: %v", err)
	}
	if len(secRes.Tickets) != 1 {
		t.Fatalf("expected 1 security ticket, got %+v", secRes)
	}
	tSec := secRes.Tickets[0]
	if tSec.Cause != store.DriftCauseSecurityRegression || tSec.Status != store.DriftTicketAutoRemediated {
		t.Fatalf("expected SECURITY_REGRESSION + AUTO_REMEDIATED, got cause=%s status=%s", tSec.Cause, tSec.Status)
	}
	// Verify bucket was ACTUALLY reverted in live cloud!
	bAfter, _ := st.GetNode(ctx, "aws_s3_bucket.data")
	if bAfter.LiveState["acl"] != "private" {
		t.Fatalf("expected bucket auto-reverted to private, got %v", bAfter.LiveState["acl"])
	}

	// 3. Scenario B — HUMAN_BREAKGLASS: on-call SRE adds emergency tag in AWS Console.
	// Must NOT be blindly overwritten! Opens OPEN ticket with BOTH revert_tx_id and adopt_tx_id!
	pm.SimulateOutOfBandDrift("aws", "aws_vpc", vpcID, func(obj map[string]any) {
		obj["tags"] = map[string]any{"Name": "main", "IncidentMitigation": "INC-404"}
	})
	bgRes, err := IngestEvent(ctx, eng, IngestReq{
		CloudTrailEvent: map[string]any{
			"detail": map[string]any{
				"eventName": "CreateTags",
				"userAgent": "console.ec2.amazonaws.com",
				"userIdentity": map[string]any{
					"arn": "arn:aws:iam::111122223333:assumed-role/AWSReservedSSO_OnCall/alice",
				},
				"requestParameters": map[string]any{
					"vpcId": vpcID,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest breakglass drift: %v", err)
	}
	if len(bgRes.Tickets) != 1 {
		t.Fatalf("expected 1 breakglass ticket, got %+v", bgRes)
	}
	tBG := bgRes.Tickets[0]
	if tBG.Cause != store.DriftCauseHumanBreakglass || tBG.Status != store.DriftTicketOpen {
		t.Fatalf("expected HUMAN_BREAKGLASS + OPEN (not blindly overwritten!), got cause=%s status=%s", tBG.Cause, tBG.Status)
	}
	if tBG.RevertTxID == "" || tBG.AdoptTxID == "" {
		t.Fatalf("expected both pre-simulated RevertTxID and AdoptTxID, got %+v", tBG)
	}

	// Resolve in ONE call by adopting the on-call engineer's break-glass fix!
	resolved, err := ResolveTicket(ctx, eng, ResolveReq{
		TicketID: tBG.TicketID,
		Choice:   "adopt",
		Actor:    "sre-agent",
		Reason:   "confirmed with alice on Slack (#inc-404)",
	})
	if err != nil {
		t.Fatalf("resolve adopt: %v", err)
	}
	if resolved.Ticket.Status != store.DriftTicketResolvedAdopt {
		t.Fatalf("expected RESOLVED_ADOPT, got %s", resolved.Ticket.Status)
	}
	vAfter, _ := st.GetNode(ctx, "aws_vpc.main")
	tags, _ := vAfter.DesiredConfig["tags"].(map[string]any)
	if vAfter.Status != store.StatusClean || tags["IncidentMitigation"] != "INC-404" {
		t.Fatalf("expected adopted break-glass tag in clean DesiredConfig, got status=%s desired=%+v", vAfter.Status, vAfter.DesiredConfig)
	}
}
