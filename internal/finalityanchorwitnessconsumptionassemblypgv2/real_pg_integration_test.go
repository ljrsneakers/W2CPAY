package finalityanchorwitnessconsumptionassemblypgv2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"
)

func TestRealPGThreePoolFactoryResolvesExactWorkflowReplayV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_READY") != "1" {
		t.Skip("real three-pool consumption assembly PG fixture disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	admin := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN", 2)
	defer admin.Close()
	admission := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN", 4)
	defer admission.Close()
	fence := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN", 4)
	defer fence.Close()
	workflow := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN", 4)
	defer workflow.Close()

	principalID, effectID, handle, expected := loadRealAssemblyIntentV2(t, ctx, admin)

	before := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID)
	if before.fencePhase != "CONSUMED" || len(before.consumedFenceSHA) != 64 ||
		before.version != 8 || before.receipts != 1 || before.acknowledgements != 1 {
		t.Fatalf("workflow terminal prerequisite phase=%s fence=%d version=%d receipts=%d acknowledgements=%d",
			before.fencePhase, len(before.consumedFenceSHA), before.version, before.receipts, before.acknowledgements)
	}

	coordinator, err := New(admission, fence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	replayCtx, replayCancel := context.WithTimeout(context.Background(), 15*time.Second)
	result := coordinator.CompleteAndApply(replayCtx, handle, expected)
	replayCancel()
	status, statusErr := result.StatusV2()
	if statusErr != nil || status != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("three-pool factory replay status=%s err=%v", status, statusErr)
	}
	receipt, err := result.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	receiptSHA, err := receipt.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	after := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID)
	if receiptSHA != before.receiptSHA || after != before {
		t.Fatalf("three-pool factory replay mutated terminal facts: receipt=%t before=%+v after=%+v",
			receiptSHA == before.receiptSHA, before, after)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_REPLAY_OK|1")
}

func TestRealPGThreePoolFactoryAppliesFreshWorkflowAndReplaysV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FRESH_READY") != "1" {
		t.Skip("fresh real three-pool consumption assembly PG fixture disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	admin := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN", 2)
	defer admin.Close()
	admission := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN", 16)
	defer admission.Close()
	fence := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN", 16)
	defer fence.Close()
	workflow := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN", 16)
	defer workflow.Close()

	principalID, effectID, handle, expected := loadRealAssemblyIntentV2(t, ctx, admin)
	var phase string
	var consumedFenceSHA *string
	var projections, receipts, acknowledgements int
	if err := admin.QueryRow(ctx, `select phase,consumed_fence_sha256,
(select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections),
(select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts),
(select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks)
from w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
where effect_id=$1`, effectID).Scan(
		&phase, &consumedFenceSHA, &projections, &receipts, &acknowledgements,
	); err != nil {
		t.Fatal(err)
	}
	if phase != "ARMED" || consumedFenceSHA != nil || projections != 0 || receipts != 0 || acknowledgements != 0 {
		t.Fatalf("fresh factory prerequisite phase=%s consumed=%v projections=%d receipts=%d acknowledgements=%d",
			phase, consumedFenceSHA, projections, receipts, acknowledgements)
	}
	beforeState := realAssemblyDigestV2([]byte("workflow-before"))
	if _, err := admin.Exec(ctx, `insert into
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections(
business_root_id,aggregate_id,aggregate_version,aggregate_state_sha256)
values('root.finality.primary','journal.finality.primary',7,$1)`, beforeState); err != nil {
		t.Fatal(err)
	}

	coordinator, err := New(admission, fence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	applyCtx, applyCancel := context.WithTimeout(context.Background(), 20*time.Second)
	first := coordinator.CompleteAndApply(applyCtx, handle, expected)
	applyCancel()
	firstStatus, firstStatusErr := first.StatusV2()
	if firstStatusErr != nil || firstStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("fresh three-pool factory status=%s err=%v", firstStatus, firstStatusErr)
	}
	firstReceipt, err := first.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	firstSHA, err := firstReceipt.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	afterFirst := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID)
	if afterFirst.fencePhase != "CONSUMED" || len(afterFirst.consumedFenceSHA) != 64 ||
		afterFirst.version != 8 || afterFirst.stateSHA != realAssemblyDigestV2([]byte("workflow-after")) ||
		afterFirst.receiptSHA != firstSHA || afterFirst.receipts != 1 || afterFirst.acknowledgements != 1 {
		t.Fatalf("fresh factory terminal facts=%+v receipt=%s", afterFirst, firstSHA)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FRESH_OK|1")

	replayCoordinator, err := New(admission, fence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	const replayCount = 100
	results := make(chan string, replayCount)
	var wait sync.WaitGroup
	for attempt := 0; attempt < replayCount; attempt++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			replayCtx, replayCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer replayCancel()
			outcome := replayCoordinator.CompleteAndApply(replayCtx, handle, expected)
			status, statusErr := outcome.StatusV2()
			if statusErr != nil || status != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
				results <- "status"
				return
			}
			receipt, receiptErr := outcome.ReceiptV2()
			if receiptErr != nil {
				results <- "receipt"
				return
			}
			digest, digestErr := receipt.SHA256V2()
			if digestErr != nil || digest != firstSHA {
				results <- "digest"
				return
			}
			results <- "ok"
		}()
	}
	wait.Wait()
	close(results)
	completed := 0
	for result := range results {
		completed++
		if result != "ok" {
			t.Fatalf("factory concurrent replay failure=%s", result)
		}
	}
	if completed != replayCount {
		t.Fatalf("factory concurrent replay count=%d", completed)
	}
	afterReplay := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID)
	if afterReplay != afterFirst {
		t.Fatalf("factory concurrent replay mutated terminal facts: first=%+v replay=%+v", afterFirst, afterReplay)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_100_REPLAY_OK|1")
}

func TestRealPGThreePoolFactoryResolvesFenceCommitAckLossV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FENCE_ACK_LOSS_READY") != "1" {
		t.Skip("real three-pool Fence ACK-loss fixture disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	admin := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN", 2)
	defer admin.Close()
	admission := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN", 4)
	defer admission.Close()
	proxyFence := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FENCE_UNKNOWN_PROXY_DSN", 1)
	workflow := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN", 4)
	defer workflow.Close()
	directFence := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN", 4)
	defer directFence.Close()

	principalID, effectID, handle, expected := loadRealAssemblyIntentV2(t, ctx, admin)
	if _, err := admin.Exec(ctx, `insert into
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections(
business_root_id,aggregate_id,aggregate_version,aggregate_state_sha256)
values('root.finality.primary','journal.finality.primary',7,$1)`, realAssemblyDigestV2([]byte("workflow-before"))); err != nil {
		t.Fatal(err)
	}
	before := readRealAssemblyWorkflowProgressV2(t, ctx, admin, effectID)
	if before.fencePhase != "ARMED" || before.consumedFenceSHA != "" || before.version != 7 ||
		before.receipts != 0 || before.acknowledgements != 0 {
		t.Fatalf("Fence ACK-loss prerequisite=%+v", before)
	}

	proxyCoordinator, err := New(admission, proxyFence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	unknownCtx, unknownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	unknown := proxyCoordinator.CompleteAndApply(unknownCtx, handle, expected)
	unknownCancel()
	proxyFence.Close()
	unknownStatus, unknownStatusErr := unknown.StatusV2()
	if unknownStatusErr != nil || unknownStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowUnknownV2 {
		t.Fatalf("Fence ACK-loss status=%s err=%v", unknownStatus, unknownStatusErr)
	}
	if _, receiptErr := unknown.ReceiptV2(); receiptErr == nil {
		t.Fatal("Fence ACK-loss exposed a Workflow receipt")
	}
	middle := readRealAssemblyWorkflowProgressV2(t, ctx, admin, effectID)
	if middle.fencePhase != "CONSUMED" || len(middle.consumedFenceSHA) != 64 ||
		middle.version != 7 || middle.stateSHA != before.stateSHA ||
		middle.receipts != 0 || middle.acknowledgements != 0 {
		t.Fatalf("Fence ACK-loss crossed Workflow boundary: before=%+v middle=%+v", before, middle)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_COMMIT_ACK_LOSS_UNKNOWN_OK|1")

	directCoordinator, err := New(admission, directFence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 15*time.Second)
	resolved := directCoordinator.CompleteAndApply(resolveCtx, handle, expected)
	resolveCancel()
	resolvedStatus, resolvedStatusErr := resolved.StatusV2()
	if resolvedStatusErr != nil || resolvedStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Fence ACK-loss fresh resolution status=%s err=%v", resolvedStatus, resolvedStatusErr)
	}
	resolvedReceipt, err := resolved.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	resolvedSHA, err := resolvedReceipt.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	terminal := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID)
	if terminal.fencePhase != "CONSUMED" || terminal.consumedFenceSHA != middle.consumedFenceSHA ||
		terminal.version != 8 || terminal.stateSHA != realAssemblyDigestV2([]byte("workflow-after")) ||
		terminal.receiptSHA != resolvedSHA || terminal.receipts != 1 || terminal.acknowledgements != 1 {
		t.Fatalf("Fence ACK-loss fresh terminal facts=%+v receipt=%s", terminal, resolvedSHA)
	}

	replayCoordinator, err := New(admission, directFence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	replayCtx, replayCancel := context.WithTimeout(context.Background(), 15*time.Second)
	replay := replayCoordinator.CompleteAndApply(replayCtx, handle, expected)
	replayCancel()
	replayStatus, replayStatusErr := replay.StatusV2()
	if replayStatusErr != nil || replayStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Fence ACK-loss terminal replay status=%s err=%v", replayStatus, replayStatusErr)
	}
	replayReceipt, err := replay.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	replaySHA, err := replayReceipt.SHA256V2()
	if err != nil || replaySHA != resolvedSHA {
		t.Fatalf("Fence ACK-loss terminal replay receipt=%s/%s err=%v", replaySHA, resolvedSHA, err)
	}
	if replayFacts := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID); replayFacts != terminal {
		t.Fatalf("Fence ACK-loss replay mutated terminal facts: terminal=%+v replay=%+v", terminal, replayFacts)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_COMMIT_ACK_LOSS_FRESH_RESOLUTION_OK|1")
}

func TestRealPGThreePoolFactoryResolvesWorkflowCommitAckLossV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_WORKFLOW_ACK_LOSS_READY") != "1" {
		t.Skip("real three-pool Workflow ACK-loss fixture disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	admin := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN", 2)
	defer admin.Close()
	admission := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN", 4)
	defer admission.Close()
	fence := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN", 4)
	defer fence.Close()
	proxyWorkflow := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_WORKFLOW_UNKNOWN_PROXY_DSN", 1)
	directWorkflow := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN", 4)
	defer directWorkflow.Close()

	principalID, effectID, handle, expected := loadRealAssemblyIntentV2(t, ctx, admin)
	if _, err := admin.Exec(ctx, `insert into
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections(
business_root_id,aggregate_id,aggregate_version,aggregate_state_sha256)
values('root.finality.primary','journal.finality.primary',7,$1)`, realAssemblyDigestV2([]byte("workflow-before"))); err != nil {
		t.Fatal(err)
	}
	before := readRealAssemblyWorkflowProgressV2(t, ctx, admin, effectID)
	if before.fencePhase != "ARMED" || before.consumedFenceSHA != "" || before.version != 7 ||
		before.receipts != 0 || before.acknowledgements != 0 {
		t.Fatalf("Workflow ACK-loss prerequisite=%+v", before)
	}

	proxyCoordinator, err := New(admission, fence, proxyWorkflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	unknownCtx, unknownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	unknown := proxyCoordinator.CompleteAndApply(unknownCtx, handle, expected)
	unknownCancel()
	proxyWorkflow.Close()
	unknownStatus, unknownStatusErr := unknown.StatusV2()
	if unknownStatusErr != nil || unknownStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowUnknownV2 {
		t.Fatalf("Workflow ACK-loss status=%s err=%v", unknownStatus, unknownStatusErr)
	}
	if _, receiptErr := unknown.ReceiptV2(); receiptErr == nil {
		t.Fatal("Workflow ACK-loss exposed an unclassified receipt")
	}
	middle := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID)
	if middle.fencePhase != "CONSUMED" || len(middle.consumedFenceSHA) != 64 ||
		middle.version != 8 || middle.stateSHA != realAssemblyDigestV2([]byte("workflow-after")) ||
		len(middle.receiptSHA) != 64 || middle.receipts != 1 || middle.acknowledgements != 1 {
		t.Fatalf("Workflow ACK-loss did not durably commit the exact effect: before=%+v middle=%+v", before, middle)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_COMMIT_ACK_LOSS_UNKNOWN_OK|1")

	directCoordinator, err := New(admission, fence, directWorkflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 15*time.Second)
	resolved := directCoordinator.CompleteAndApply(resolveCtx, handle, expected)
	resolveCancel()
	resolvedStatus, resolvedStatusErr := resolved.StatusV2()
	if resolvedStatusErr != nil || resolvedStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Workflow ACK-loss fresh resolution status=%s err=%v", resolvedStatus, resolvedStatusErr)
	}
	resolvedReceipt, err := resolved.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	resolvedSHA, err := resolvedReceipt.SHA256V2()
	if err != nil || resolvedSHA != middle.receiptSHA {
		t.Fatalf("Workflow ACK-loss fresh receipt=%s/%s err=%v", resolvedSHA, middle.receiptSHA, err)
	}
	if resolvedFacts := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID); resolvedFacts != middle {
		t.Fatalf("Workflow ACK-loss fresh resolution mutated committed facts: middle=%+v resolved=%+v", middle, resolvedFacts)
	}

	replayCoordinator, err := New(admission, fence, directWorkflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	replayCtx, replayCancel := context.WithTimeout(context.Background(), 15*time.Second)
	replay := replayCoordinator.CompleteAndApply(replayCtx, handle, expected)
	replayCancel()
	replayStatus, replayStatusErr := replay.StatusV2()
	if replayStatusErr != nil || replayStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Workflow ACK-loss terminal replay status=%s err=%v", replayStatus, replayStatusErr)
	}
	replayReceipt, err := replay.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	replaySHA, err := replayReceipt.SHA256V2()
	if err != nil || replaySHA != resolvedSHA {
		t.Fatalf("Workflow ACK-loss terminal replay receipt=%s/%s err=%v", replaySHA, resolvedSHA, err)
	}
	if replayFacts := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID); replayFacts != middle {
		t.Fatalf("Workflow ACK-loss replay mutated committed facts: middle=%+v replay=%+v", middle, replayFacts)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_COMMIT_ACK_LOSS_FRESH_RESOLUTION_OK|1")
}

func TestRealPGThreePoolFactoryKeepsPositiveAdmissionAcrossRollbackAckLossV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_ADMISSION_POSITIVE_ROLLBACK_ACK_LOSS_READY") != "1" {
		t.Skip("real three-pool positive Admission rollback ACK-loss fixture disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	admin := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN", 2)
	defer admin.Close()
	proxyAdmission := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_ADMISSION_ROLLBACK_PROXY_DSN", 1)
	directAdmission := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN", 4)
	defer directAdmission.Close()
	fence := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN", 4)
	defer fence.Close()
	workflow := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN", 4)
	defer workflow.Close()

	principalID, effectID, handle, expected := loadRealAssemblyIntentV2(t, ctx, admin)
	if _, err := admin.Exec(ctx, `insert into
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections(
business_root_id,aggregate_id,aggregate_version,aggregate_state_sha256)
values('root.finality.primary','journal.finality.primary',7,$1)`, realAssemblyDigestV2([]byte("workflow-before"))); err != nil {
		t.Fatal(err)
	}
	before := readRealAssemblyWorkflowProgressV2(t, ctx, admin, effectID)
	if before.fencePhase != "ARMED" || before.consumedFenceSHA != "" || before.version != 7 ||
		before.receipts != 0 || before.acknowledgements != 0 {
		t.Fatalf("Admission rollback ACK-loss prerequisite=%+v", before)
	}

	proxyCoordinator, err := New(proxyAdmission, fence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	applyCtx, applyCancel := context.WithTimeout(context.Background(), 15*time.Second)
	applied := proxyCoordinator.CompleteAndApply(applyCtx, handle, expected)
	applyCancel()
	proxyAdmission.Close()
	appliedStatus, appliedStatusErr := applied.StatusV2()
	if appliedStatusErr != nil || appliedStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("positive Admission rollback ACK-loss status=%s err=%v", appliedStatus, appliedStatusErr)
	}
	appliedReceipt, err := applied.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	appliedSHA, err := appliedReceipt.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	terminal := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID)
	if terminal.fencePhase != "CONSUMED" || len(terminal.consumedFenceSHA) != 64 ||
		terminal.version != 8 || terminal.stateSHA != realAssemblyDigestV2([]byte("workflow-after")) ||
		terminal.receiptSHA != appliedSHA || terminal.receipts != 1 || terminal.acknowledgements != 1 {
		t.Fatalf("positive Admission rollback ACK-loss terminal facts=%+v receipt=%s", terminal, appliedSHA)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_ADMISSION_POSITIVE_ROLLBACK_ACK_LOSS_APPLIED_OK|1")

	directCoordinator, err := New(directAdmission, fence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	replayCtx, replayCancel := context.WithTimeout(context.Background(), 15*time.Second)
	replay := directCoordinator.CompleteAndApply(replayCtx, handle, expected)
	replayCancel()
	replayStatus, replayStatusErr := replay.StatusV2()
	if replayStatusErr != nil || replayStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("positive Admission rollback ACK-loss fresh replay status=%s err=%v", replayStatus, replayStatusErr)
	}
	replayReceipt, err := replay.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	replaySHA, err := replayReceipt.SHA256V2()
	if err != nil || replaySHA != appliedSHA {
		t.Fatalf("positive Admission rollback ACK-loss fresh replay receipt=%s/%s err=%v", replaySHA, appliedSHA, err)
	}
	if replayFacts := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID); replayFacts != terminal {
		t.Fatalf("positive Admission rollback ACK-loss fresh replay mutated terminal facts: terminal=%+v replay=%+v", terminal, replayFacts)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_ADMISSION_POSITIVE_ROLLBACK_ACK_LOSS_FRESH_REPLAY_OK|1")
}

func TestRealPGThreePoolFactoryKeepsResolveOnlyUnknownAcrossAdmissionRollbackAckLossV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_ADMISSION_RESOLVE_ONLY_ROLLBACK_ACK_LOSS_READY") != "1" {
		t.Skip("real three-pool RESOLVE_ONLY Admission rollback ACK-loss fixture disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	admin := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN", 2)
	defer admin.Close()
	proxyAdmission := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_ADMISSION_RESOLVE_ONLY_ROLLBACK_PROXY_DSN", 1)
	directAdmission := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN", 2)
	defer directAdmission.Close()
	fence := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN", 2)
	defer fence.Close()
	workflow := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN", 2)
	defer workflow.Close()

	principalID, effectID, handle, expected := loadRealAssemblyIntentV2(t, ctx, admin)
	assertRealAssemblyResolveOnlyFactsV2(t, ctx, admin, effectID)
	proxyCoordinator, err := New(proxyAdmission, fence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	unknownCtx, unknownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	unknown := proxyCoordinator.CompleteAndApply(unknownCtx, handle, expected)
	unknownCancel()
	proxyAdmission.Close()
	unknownStatus, unknownStatusErr := unknown.StatusV2()
	if unknownStatusErr != nil || unknownStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowUnknownV2 {
		t.Fatalf("RESOLVE_ONLY Admission rollback ACK-loss status=%s err=%v", unknownStatus, unknownStatusErr)
	}
	if _, recordErr := unknown.RecordForLocalAdmissionV2(); recordErr == nil {
		t.Fatal("RESOLVE_ONLY Admission rollback ACK-loss exposed a retry Record")
	}
	assertRealAssemblyResolveOnlyFactsV2(t, ctx, admin, effectID)
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_ADMISSION_RESOLVE_ONLY_ROLLBACK_ACK_LOSS_UNKNOWN_OK|1")

	directCoordinator, err := New(directAdmission, fence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 15*time.Second)
	resolved := directCoordinator.CompleteAndApply(resolveCtx, handle, expected)
	resolveCancel()
	resolvedStatus, resolvedStatusErr := resolved.StatusV2()
	if resolvedStatusErr != nil || resolvedStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowRolledBackResolveOnlyV2 {
		t.Fatalf("RESOLVE_ONLY Admission fresh resolution status=%s err=%v", resolvedStatus, resolvedStatusErr)
	}
	if _, recordErr := resolved.RecordForLocalAdmissionV2(); recordErr != nil {
		t.Fatalf("RESOLVE_ONLY Admission fresh resolution omitted pinned Record: %v", recordErr)
	}
	assertRealAssemblyResolveOnlyFactsV2(t, ctx, admin, effectID)
}

func TestRealPGThreePoolFactoryResolvesFenceCommitRollbackAckLossV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FENCE_COMMIT_ROLLBACK_ACK_LOSS_READY") != "1" {
		t.Skip("real three-pool Fence COMMIT-rollback ACK-loss fixture disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	admin := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN", 2)
	defer admin.Close()
	admission := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN", 4)
	defer admission.Close()
	proxyFence := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FENCE_COMMIT_ROLLBACK_PROXY_DSN", 1)
	directFence := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN", 4)
	defer directFence.Close()
	workflow := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN", 4)
	defer workflow.Close()

	principalID, effectID, handle, expected := loadRealAssemblyIntentV2(t, ctx, admin)
	if _, err := admin.Exec(ctx, `insert into
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections(
business_root_id,aggregate_id,aggregate_version,aggregate_state_sha256)
values('root.finality.primary','journal.finality.primary',7,$1)`, realAssemblyDigestV2([]byte("workflow-before"))); err != nil {
		t.Fatal(err)
	}
	before := readRealAssemblyWorkflowProgressV2(t, ctx, admin, effectID)
	if before.fencePhase != "ARMED" || before.consumedFenceSHA != "" || before.version != 7 ||
		before.receipts != 0 || before.acknowledgements != 0 {
		t.Fatalf("Fence COMMIT-rollback ACK-loss prerequisite=%+v", before)
	}

	installRealAssemblyFenceCommitRollbackFaultV2(t, ctx, admin)
	proxyCoordinator, err := New(admission, proxyFence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	unknownCtx, unknownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	unknown := proxyCoordinator.CompleteAndApply(unknownCtx, handle, expected)
	unknownCancel()
	proxyFence.Close()
	unknownStatus, unknownStatusErr := unknown.StatusV2()
	if unknownStatusErr != nil || unknownStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowUnknownV2 {
		t.Fatalf("Fence COMMIT-rollback ACK-loss status=%s err=%v", unknownStatus, unknownStatusErr)
	}
	if _, receiptErr := unknown.ReceiptV2(); receiptErr == nil {
		t.Fatal("Fence COMMIT-rollback ACK-loss exposed a Workflow receipt")
	}
	middle := readRealAssemblyWorkflowProgressV2(t, ctx, admin, effectID)
	if middle != before {
		t.Fatalf("Fence COMMIT-rollback ACK-loss crossed the rollback boundary: before=%+v middle=%+v", before, middle)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_COMMIT_ROLLBACK_ACK_LOSS_UNKNOWN_OK|1")

	removeRealAssemblyFenceCommitRollbackFaultV2(t, ctx, admin)
	directCoordinator, err := New(admission, directFence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 15*time.Second)
	resolved := directCoordinator.CompleteAndApply(resolveCtx, handle, expected)
	resolveCancel()
	resolvedStatus, resolvedStatusErr := resolved.StatusV2()
	if resolvedStatusErr != nil || resolvedStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Fence COMMIT-rollback ACK-loss fresh resolution status=%s err=%v", resolvedStatus, resolvedStatusErr)
	}
	resolvedReceipt, err := resolved.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	resolvedSHA, err := resolvedReceipt.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	terminal := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID)
	if terminal.fencePhase != "CONSUMED" || len(terminal.consumedFenceSHA) != 64 ||
		terminal.version != 8 || terminal.stateSHA != realAssemblyDigestV2([]byte("workflow-after")) ||
		terminal.receiptSHA != resolvedSHA || terminal.receipts != 1 || terminal.acknowledgements != 1 {
		t.Fatalf("Fence COMMIT-rollback ACK-loss fresh terminal facts=%+v receipt=%s", terminal, resolvedSHA)
	}

	replayCoordinator, err := New(admission, directFence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	replayCtx, replayCancel := context.WithTimeout(context.Background(), 15*time.Second)
	replay := replayCoordinator.CompleteAndApply(replayCtx, handle, expected)
	replayCancel()
	replayStatus, replayStatusErr := replay.StatusV2()
	if replayStatusErr != nil || replayStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Fence COMMIT-rollback ACK-loss terminal replay status=%s err=%v", replayStatus, replayStatusErr)
	}
	replayReceipt, err := replay.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	replaySHA, err := replayReceipt.SHA256V2()
	if err != nil || replaySHA != resolvedSHA {
		t.Fatalf("Fence COMMIT-rollback ACK-loss terminal replay receipt=%s/%s err=%v", replaySHA, resolvedSHA, err)
	}
	if replayFacts := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID); replayFacts != terminal {
		t.Fatalf("Fence COMMIT-rollback ACK-loss replay mutated terminal facts: terminal=%+v replay=%+v", terminal, replayFacts)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_COMMIT_ROLLBACK_ACK_LOSS_FRESH_RESOLUTION_OK|1")
}

func TestRealPGThreePoolFactoryResolvesWorkflowCommitRollbackAckLossV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_WORKFLOW_COMMIT_ROLLBACK_ACK_LOSS_READY") != "1" {
		t.Skip("real three-pool Workflow COMMIT-rollback ACK-loss fixture disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	admin := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN", 2)
	defer admin.Close()
	admission := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN", 4)
	defer admission.Close()
	fence := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN", 4)
	defer fence.Close()
	proxyWorkflow := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_WORKFLOW_COMMIT_ROLLBACK_PROXY_DSN", 1)
	directWorkflow := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN", 4)
	defer directWorkflow.Close()

	principalID, effectID, handle, expected := loadRealAssemblyIntentV2(t, ctx, admin)
	beforeState := realAssemblyDigestV2([]byte("workflow-before"))
	if _, err := admin.Exec(ctx, `insert into
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections(
business_root_id,aggregate_id,aggregate_version,aggregate_state_sha256)
values('root.finality.primary','journal.finality.primary',7,$1)`, beforeState); err != nil {
		t.Fatal(err)
	}
	before := readRealAssemblyWorkflowProgressV2(t, ctx, admin, effectID)
	if before.fencePhase != "ARMED" || before.consumedFenceSHA != "" || before.version != 7 ||
		before.stateSHA != beforeState || before.receipts != 0 || before.acknowledgements != 0 {
		t.Fatalf("Workflow COMMIT-rollback ACK-loss prerequisite=%+v", before)
	}

	installRealAssemblyWorkflowCommitRollbackFaultV2(t, ctx, admin)
	proxyCoordinator, err := New(admission, fence, proxyWorkflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	unknownCtx, unknownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	unknown := proxyCoordinator.CompleteAndApply(unknownCtx, handle, expected)
	unknownCancel()
	proxyWorkflow.Close()
	unknownStatus, unknownStatusErr := unknown.StatusV2()
	if unknownStatusErr != nil || unknownStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowUnknownV2 {
		t.Fatalf("Workflow COMMIT-rollback ACK-loss status=%s err=%v", unknownStatus, unknownStatusErr)
	}
	if _, receiptErr := unknown.ReceiptV2(); receiptErr == nil {
		t.Fatal("Workflow COMMIT-rollback ACK-loss exposed a Workflow receipt")
	}
	middle := readRealAssemblyWorkflowProgressV2(t, ctx, admin, effectID)
	if middle.fencePhase != "CONSUMED" || len(middle.consumedFenceSHA) != 64 ||
		middle.version != 7 || middle.stateSHA != beforeState ||
		middle.receipts != 0 || middle.acknowledgements != 0 {
		t.Fatalf("Workflow COMMIT-rollback ACK-loss did not preserve the exact Workflow predecessor: before=%+v middle=%+v", before, middle)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_COMMIT_ROLLBACK_ACK_LOSS_UNKNOWN_OK|1")

	removeRealAssemblyWorkflowCommitRollbackFaultV2(t, ctx, admin)
	directCoordinator, err := New(admission, fence, directWorkflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 15*time.Second)
	resolved := directCoordinator.CompleteAndApply(resolveCtx, handle, expected)
	resolveCancel()
	resolvedStatus, resolvedStatusErr := resolved.StatusV2()
	if resolvedStatusErr != nil || resolvedStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Workflow COMMIT-rollback ACK-loss fresh resolution status=%s err=%v", resolvedStatus, resolvedStatusErr)
	}
	resolvedReceipt, err := resolved.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	resolvedSHA, err := resolvedReceipt.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	terminal := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID)
	if terminal.fencePhase != "CONSUMED" || terminal.consumedFenceSHA != middle.consumedFenceSHA ||
		terminal.version != 8 || terminal.stateSHA != realAssemblyDigestV2([]byte("workflow-after")) ||
		terminal.receiptSHA != resolvedSHA || terminal.receipts != 1 || terminal.acknowledgements != 1 {
		t.Fatalf("Workflow COMMIT-rollback ACK-loss fresh terminal facts=%+v receipt=%s", terminal, resolvedSHA)
	}

	replayCoordinator, err := New(admission, fence, directWorkflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	replayCtx, replayCancel := context.WithTimeout(context.Background(), 15*time.Second)
	replay := replayCoordinator.CompleteAndApply(replayCtx, handle, expected)
	replayCancel()
	replayStatus, replayStatusErr := replay.StatusV2()
	if replayStatusErr != nil || replayStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Workflow COMMIT-rollback ACK-loss terminal replay status=%s err=%v", replayStatus, replayStatusErr)
	}
	replayReceipt, err := replay.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	replaySHA, err := replayReceipt.SHA256V2()
	if err != nil || replaySHA != resolvedSHA {
		t.Fatalf("Workflow COMMIT-rollback ACK-loss terminal replay receipt=%s/%s err=%v", replaySHA, resolvedSHA, err)
	}
	if replayFacts := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID); replayFacts != terminal {
		t.Fatalf("Workflow COMMIT-rollback ACK-loss replay mutated terminal facts: terminal=%+v replay=%+v", terminal, replayFacts)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_COMMIT_ROLLBACK_ACK_LOSS_FRESH_RESOLUTION_OK|1")
}

func TestRealPGThreePoolFactoryKeepsExactWorkflowReceiptAcrossTerminalRollbackAckLossV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_WORKFLOW_TERMINAL_ROLLBACK_ACK_LOSS_READY") != "1" {
		t.Skip("real three-pool Workflow terminal ROLLBACK ACK-loss fixture disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	admin := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN", 2)
	defer admin.Close()
	admission := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN", 4)
	defer admission.Close()
	fence := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN", 4)
	defer fence.Close()
	directWorkflow := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN", 4)
	defer directWorkflow.Close()
	proxyWorkflow := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_WORKFLOW_TERMINAL_ROLLBACK_PROXY_DSN", 1)

	principalID, effectID, handle, expected := loadRealAssemblyIntentV2(t, ctx, admin)
	if _, err := admin.Exec(ctx, `insert into
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections(
business_root_id,aggregate_id,aggregate_version,aggregate_state_sha256)
values('root.finality.primary','journal.finality.primary',7,$1)`, realAssemblyDigestV2([]byte("workflow-before"))); err != nil {
		t.Fatal(err)
	}

	directCoordinator, err := New(admission, fence, directWorkflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	applyCtx, applyCancel := context.WithTimeout(context.Background(), 15*time.Second)
	applied := directCoordinator.CompleteAndApply(applyCtx, handle, expected)
	applyCancel()
	appliedStatus, appliedStatusErr := applied.StatusV2()
	if appliedStatusErr != nil || appliedStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Workflow terminal ROLLBACK ACK-loss setup status=%s err=%v", appliedStatus, appliedStatusErr)
	}
	appliedReceipt, err := applied.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	appliedSHA, err := appliedReceipt.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	terminal := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID)
	if terminal.fencePhase != "CONSUMED" || len(terminal.consumedFenceSHA) != 64 ||
		terminal.version != 8 || terminal.stateSHA != realAssemblyDigestV2([]byte("workflow-after")) ||
		terminal.receiptSHA != appliedSHA || terminal.receipts != 1 || terminal.acknowledgements != 1 {
		t.Fatalf("Workflow terminal ROLLBACK ACK-loss setup facts=%+v receipt=%s", terminal, appliedSHA)
	}

	proxyCoordinator, err := New(admission, fence, proxyWorkflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	unknownWireCtx, unknownWireCancel := context.WithTimeout(context.Background(), 15*time.Second)
	exact := proxyCoordinator.CompleteAndApply(unknownWireCtx, handle, expected)
	unknownWireCancel()
	proxyWorkflow.Close()
	exactStatus, exactStatusErr := exact.StatusV2()
	if exactStatusErr != nil || exactStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Workflow terminal ROLLBACK ACK-loss exact status=%s err=%v", exactStatus, exactStatusErr)
	}
	exactReceipt, err := exact.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	exactSHA, err := exactReceipt.SHA256V2()
	if err != nil || exactSHA != appliedSHA {
		t.Fatalf("Workflow terminal ROLLBACK ACK-loss receipt=%s/%s err=%v", exactSHA, appliedSHA, err)
	}
	if exactFacts := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID); exactFacts != terminal {
		t.Fatalf("Workflow terminal ROLLBACK ACK-loss mutated terminal facts: terminal=%+v exact=%+v", terminal, exactFacts)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_TERMINAL_ROLLBACK_ACK_LOSS_EXACT_OK|1")

	freshCoordinator, err := New(admission, fence, directWorkflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	freshCtx, freshCancel := context.WithTimeout(context.Background(), 15*time.Second)
	fresh := freshCoordinator.CompleteAndApply(freshCtx, handle, expected)
	freshCancel()
	freshStatus, freshStatusErr := fresh.StatusV2()
	if freshStatusErr != nil || freshStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Workflow terminal ROLLBACK ACK-loss fresh replay status=%s err=%v", freshStatus, freshStatusErr)
	}
	freshReceipt, err := fresh.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	freshSHA, err := freshReceipt.SHA256V2()
	if err != nil || freshSHA != appliedSHA {
		t.Fatalf("Workflow terminal ROLLBACK ACK-loss fresh receipt=%s/%s err=%v", freshSHA, appliedSHA, err)
	}
	if freshFacts := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID); freshFacts != terminal {
		t.Fatalf("Workflow terminal ROLLBACK ACK-loss fresh replay mutated facts: terminal=%+v fresh=%+v", terminal, freshFacts)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_WORKFLOW_TERMINAL_ROLLBACK_ACK_LOSS_FRESH_REPLAY_OK|1")
}

func TestRealPGThreePoolFactoryKeepsExactFenceAcrossTerminalRollbackAckLossV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FENCE_TERMINAL_ROLLBACK_ACK_LOSS_READY") != "1" {
		t.Skip("real three-pool Fence terminal ROLLBACK ACK-loss fixture disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	admin := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN", 2)
	defer admin.Close()
	admission := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN", 4)
	defer admission.Close()
	directFence := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN", 4)
	defer directFence.Close()
	proxyFence := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_FENCE_TERMINAL_ROLLBACK_PROXY_DSN", 1)
	defer proxyFence.Close()
	workflow := openRealAssemblyPoolV2(t, ctx, "W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN", 4)
	defer workflow.Close()

	principalID, effectID, handle, expected := loadRealAssemblyIntentV2(t, ctx, admin)
	if _, err := admin.Exec(ctx, `insert into
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections(
business_root_id,aggregate_id,aggregate_version,aggregate_state_sha256)
values('root.finality.primary','journal.finality.primary',7,$1)`, realAssemblyDigestV2([]byte("workflow-before"))); err != nil {
		t.Fatal(err)
	}

	directCoordinator, err := New(admission, directFence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	applyCtx, applyCancel := context.WithTimeout(context.Background(), 15*time.Second)
	applied := directCoordinator.CompleteAndApply(applyCtx, handle, expected)
	applyCancel()
	appliedStatus, appliedStatusErr := applied.StatusV2()
	if appliedStatusErr != nil || appliedStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Fence terminal ROLLBACK ACK-loss setup status=%s err=%v", appliedStatus, appliedStatusErr)
	}
	appliedReceipt, err := applied.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	appliedSHA, err := appliedReceipt.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	terminal := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID)
	if terminal.fencePhase != "CONSUMED" || len(terminal.consumedFenceSHA) != 64 ||
		terminal.version != 8 || terminal.stateSHA != realAssemblyDigestV2([]byte("workflow-after")) ||
		terminal.receiptSHA != appliedSHA || terminal.receipts != 1 || terminal.acknowledgements != 1 {
		t.Fatalf("Fence terminal ROLLBACK ACK-loss setup facts=%+v receipt=%s", terminal, appliedSHA)
	}

	proxyCoordinator, err := New(admission, proxyFence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	exactCtx, exactCancel := context.WithTimeout(context.Background(), 15*time.Second)
	exact := proxyCoordinator.CompleteAndApply(exactCtx, handle, expected)
	exactCancel()
	proxyFence.Close()
	exactStatus, exactStatusErr := exact.StatusV2()
	if exactStatusErr != nil || exactStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Fence terminal ROLLBACK ACK-loss exact status=%s err=%v", exactStatus, exactStatusErr)
	}
	exactReceipt, err := exact.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	exactSHA, err := exactReceipt.SHA256V2()
	if err != nil || exactSHA != appliedSHA {
		t.Fatalf("Fence terminal ROLLBACK ACK-loss receipt=%s/%s err=%v", exactSHA, appliedSHA, err)
	}
	if exactFacts := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID); exactFacts != terminal {
		t.Fatalf("Fence terminal ROLLBACK ACK-loss mutated permanent facts: terminal=%+v exact=%+v", terminal, exactFacts)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_TERMINAL_ROLLBACK_ACK_LOSS_EXACT_OK|1")

	freshCoordinator, err := New(admission, directFence, workflow, ConfigV2{
		PrincipalID: principalID, BusinessRootID: "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	freshCtx, freshCancel := context.WithTimeout(context.Background(), 15*time.Second)
	fresh := freshCoordinator.CompleteAndApply(freshCtx, handle, expected)
	freshCancel()
	freshStatus, freshStatusErr := fresh.StatusV2()
	if freshStatusErr != nil || freshStatus != finalityanchorwitnessconsumptionassemblyv2.WorkflowAppliedExactV2 {
		t.Fatalf("Fence terminal ROLLBACK ACK-loss fresh replay status=%s err=%v", freshStatus, freshStatusErr)
	}
	freshReceipt, err := fresh.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	freshSHA, err := freshReceipt.SHA256V2()
	if err != nil || freshSHA != appliedSHA {
		t.Fatalf("Fence terminal ROLLBACK ACK-loss fresh receipt=%s/%s err=%v", freshSHA, appliedSHA, err)
	}
	if freshFacts := readRealAssemblyWorkflowFactsV2(t, ctx, admin, effectID); freshFacts != terminal {
		t.Fatalf("Fence terminal ROLLBACK ACK-loss fresh replay mutated facts: terminal=%+v fresh=%+v", terminal, freshFacts)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CONSUMPTION_ASSEMBLY_PG_V2_REAL_FACTORY_FENCE_TERMINAL_ROLLBACK_ACK_LOSS_FRESH_REPLAY_OK|1")
}

type realAssemblyWorkflowProgressV2 struct {
	fencePhase       string
	consumedFenceSHA string
	version          int64
	stateSHA         string
	receipts         int
	acknowledgements int
}

func readRealAssemblyWorkflowProgressV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
	effectID string,
) realAssemblyWorkflowProgressV2 {
	t.Helper()
	var progress realAssemblyWorkflowProgressV2
	if err := admin.QueryRow(ctx, `select f.phase,coalesce(f.consumed_fence_sha256::text,''),
p.aggregate_version,p.aggregate_state_sha256,
(select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts where effect_id=$1),
(select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks where effect_id=$1)
from w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences f
cross join w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections p
where f.effect_id=$1 and p.business_root_id='root.finality.primary' and p.aggregate_id='journal.finality.primary'`, effectID).Scan(
		&progress.fencePhase, &progress.consumedFenceSHA, &progress.version, &progress.stateSHA,
		&progress.receipts, &progress.acknowledgements,
	); err != nil {
		t.Fatal(err)
	}
	return progress
}

func loadRealAssemblyIntentV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
) (string, string, finalityanchorwitnessadmissionv2.IntentHandleV2, finalityanchorwitnessadmissionv2.ExpectedConsumptionV2) {
	t.Helper()
	var intentID, principalID, effectID string
	var observedRecordRaw []byte
	if err := admin.QueryRow(ctx, `select intent_id,principal_id,effect_id,observed_record_raw
from w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
where intent_id='intent.admission.pg.real'`).Scan(
		&intentID, &principalID, &effectID, &observedRecordRaw,
	); err != nil {
		t.Fatal(err)
	}
	record, err := finalityanchorexactledgerv2.ParseCanonicalRecordV2(observedRecordRaw)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := finalityanchorwitnessadmissionv2.NewExpectedConsumptionV2(record)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := finalityanchorwitnessadmissionv2.NewIntentHandleV2(intentID)
	if err != nil {
		t.Fatal(err)
	}
	return principalID, effectID, handle, expected
}

func assertRealAssemblyResolveOnlyFactsV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
	effectID string,
) {
	t.Helper()
	var phase string
	var journal, tombstone, transition, outbox, fence, receipt, acknowledgement int
	if err := admin.QueryRow(ctx, `select
  (select phase from w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents where intent_id='intent.admission.pg.real'),
  (select count(*) from w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals where effect_id=$1),
  (select count(*) from w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones where effect_id=$1),
  (select count(*) from w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations where intent_id='intent.admission.pg.real'),
  (select count(*) from w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox where effect_id=$1),
  (select count(*) from w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences where effect_id=$1),
  (select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts where effect_id=$1),
  (select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks where effect_id=$1)`, effectID).Scan(
		&phase, &journal, &tombstone, &transition, &outbox, &fence, &receipt, &acknowledgement,
	); err != nil {
		t.Fatal(err)
	}
	if phase != finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2 || journal != 0 || tombstone != 0 ||
		transition != 0 || outbox != 0 || fence != 0 || receipt != 0 || acknowledgement != 0 {
		t.Fatalf("RESOLVE_ONLY facts phase=%s journal=%d tombstone=%d transition=%d outbox=%d fence=%d receipt=%d ack=%d",
			phase, journal, tombstone, transition, outbox, fence, receipt, acknowledgement)
	}
}

func realAssemblyDigestV2(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func installRealAssemblyFenceCommitRollbackFaultV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
) {
	t.Helper()
	if _, err := admin.Exec(ctx, `create function w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.candidate_factory_fence_commit_rollback_v2()
returns trigger language plpgsql as $$
begin
  if new.phase = 'CONSUMED' then
    raise exception using errcode='P2199', message='candidate deferred factory Fence COMMIT rollback fault';
  end if;
  return null;
end $$;
revoke all on function w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.candidate_factory_fence_commit_rollback_v2() from public;
create constraint trigger candidate_factory_fence_commit_rollback_v2
after update on w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
deferrable initially deferred for each row execute function w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.candidate_factory_fence_commit_rollback_v2()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		_, _ = admin.Exec(cleanupCtx, `drop trigger if exists candidate_factory_fence_commit_rollback_v2 on w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences;
drop function if exists w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.candidate_factory_fence_commit_rollback_v2()`)
	})
}

func removeRealAssemblyFenceCommitRollbackFaultV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
) {
	t.Helper()
	if _, err := admin.Exec(ctx, `drop trigger if exists candidate_factory_fence_commit_rollback_v2 on w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences;
drop function if exists w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.candidate_factory_fence_commit_rollback_v2()`); err != nil {
		t.Fatal(err)
	}
}

func installRealAssemblyWorkflowCommitRollbackFaultV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
) {
	t.Helper()
	if _, err := admin.Exec(ctx, `drop trigger if exists candidate_factory_workflow_commit_rollback_v2 on w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts;
drop function if exists w2cpay_finality_anchor_witness_workflow_authority_pg_v2.candidate_factory_workflow_commit_rollback_v2();
create function w2cpay_finality_anchor_witness_workflow_authority_pg_v2.candidate_factory_workflow_commit_rollback_v2()
returns trigger language plpgsql as $$
begin
  raise exception using errcode='P2199', message='candidate deferred factory Workflow COMMIT rollback fault';
end $$;
revoke all on function w2cpay_finality_anchor_witness_workflow_authority_pg_v2.candidate_factory_workflow_commit_rollback_v2() from public;
create constraint trigger candidate_factory_workflow_commit_rollback_v2
after insert on w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts
deferrable initially deferred for each row execute function w2cpay_finality_anchor_witness_workflow_authority_pg_v2.candidate_factory_workflow_commit_rollback_v2()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		_, _ = admin.Exec(cleanupCtx, `drop trigger if exists candidate_factory_workflow_commit_rollback_v2 on w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts;
drop function if exists w2cpay_finality_anchor_witness_workflow_authority_pg_v2.candidate_factory_workflow_commit_rollback_v2()`)
	})
}

func removeRealAssemblyWorkflowCommitRollbackFaultV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
) {
	t.Helper()
	if _, err := admin.Exec(ctx, `drop trigger if exists candidate_factory_workflow_commit_rollback_v2 on w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts;
drop function if exists w2cpay_finality_anchor_witness_workflow_authority_pg_v2.candidate_factory_workflow_commit_rollback_v2()`); err != nil {
		t.Fatal(err)
	}
}

type realAssemblyWorkflowFactsV2 struct {
	fencePhase       string
	consumedFenceSHA string
	version          int64
	stateSHA         string
	receiptSHA       string
	receipts         int
	acknowledgements int
}

func readRealAssemblyWorkflowFactsV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
	effectID string,
) realAssemblyWorkflowFactsV2 {
	t.Helper()
	var facts realAssemblyWorkflowFactsV2
	if err := admin.QueryRow(ctx, `select
(select phase from w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences where effect_id=$1),
(select consumed_fence_sha256 from w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences where effect_id=$1),
p.aggregate_version,p.aggregate_state_sha256,r.receipt_sha256,
(select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts where effect_id=$1),
(select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks where effect_id=$1)
from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections p
join w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts r
  on r.effect_id=$1 and r.business_root_id=p.business_root_id and r.target_aggregate_id=p.aggregate_id
where p.business_root_id='root.finality.primary' and p.aggregate_id='journal.finality.primary'`, effectID).Scan(
		&facts.fencePhase, &facts.consumedFenceSHA, &facts.version, &facts.stateSHA,
		&facts.receiptSHA, &facts.receipts, &facts.acknowledgements,
	); err != nil {
		t.Fatal(err)
	}
	return facts
}

func openRealAssemblyPoolV2(
	t *testing.T,
	ctx context.Context,
	environment string,
	maxConnections int32,
) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig(os.Getenv(environment))
	if err != nil {
		t.Fatal(err)
	}
	config.MaxConns = maxConnections
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	return pool
}
