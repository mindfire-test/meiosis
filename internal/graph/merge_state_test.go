package graph_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/mindfire-test/meiosis/internal/graph"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

func TestAttemptForWorldAndMarkMerged(t *testing.T) {
	env := newAttemptEnv(t)
	intent := env.intent(t, specv1.ScopeModeEnforce)
	attempt := env.open(t, intent)
	if _, err := env.write(attempt, "src/a.go", "x"); err != nil {
		t.Fatal(err)
	}
	res, err := env.store.CommitAttempt(context.Background(), graph.CommitParams{
		Attempt: attempt.ID, Author: "agent:impl",
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	found, err := env.store.AttemptForWorld(context.Background(), res.Attempt.World)
	if err != nil || found.ID != attempt.ID {
		t.Fatalf("AttemptForWorld = %+v, %v", found, err)
	}
	if _, err = env.store.AttemptForWorld(context.Background(), graph.EmptyWorld()); !errors.Is(err, graph.ErrNoAttemptForWorld) {
		t.Fatalf("empty world error = %v", err)
	}

	if err = env.store.MarkMerged(context.Background(), attempt.ID, "human:lakin", env.keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
	got, err := env.store.GetAttempt(context.Background(), attempt.ID)
	if err != nil || got.Status != specv1.AttemptStatusMerged {
		t.Fatalf("attempt status = %+v, %v", got, err)
	}
	view, err := env.store.GetIntentView(context.Background(), intent.ID)
	if err != nil || view.CurrentStatus != specv1.IntentStatusMerged {
		t.Fatalf("intent status = %+v, %v", view, err)
	}
	// Idempotent.
	if err = env.store.MarkMerged(context.Background(), attempt.ID, "human:lakin", env.keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
}

func TestMarkMergedRequiresOpenAttempt(t *testing.T) {
	env := newAttemptEnv(t)
	attempt := env.open(t, env.intent(t, specv1.ScopeModeEnforce))
	abandoned := attempt
	abandoned.Status = specv1.AttemptStatusAbandoned
	if err := env.store.PutAttempt(context.Background(), abandoned); err != nil {
		t.Fatal(err)
	}
	if err := env.store.MarkMerged(context.Background(), attempt.ID, "human:lakin", env.keys.PrivateKey); !errors.Is(err, graph.ErrAttemptNotOpen) {
		t.Fatalf("error = %v, want ErrAttemptNotOpen", err)
	}
}

func TestProtectedMergePathReadyAttempt(t *testing.T) {
	// Smoke: produce a merge verdict for a world so pushhook tests can reuse the pattern.
	env := newAttemptEnv(t)
	attempt := env.open(t, env.intent(t, specv1.ScopeModeEnforce))
	if _, err := env.write(attempt, "src/a.go", "x"); err != nil {
		t.Fatal(err)
	}
	res, err := env.store.CommitAttempt(context.Background(), graph.CommitParams{
		Attempt: attempt.ID, Author: "agent:impl",
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = env.store.SubmitEvidence(context.Background(), graph.SubmitEvidenceParams{
		Attempt: attempt.ID, Producer: "agent:ci", World: res.Attempt.World,
		Kind: specv1.EvidenceKindTestRun, Outcome: specv1.EvidenceOutcomePass,
		Payload: json.RawMessage(`{"passed":1}`),
	}, env.keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
	verdict, err := env.store.EvaluateMerge(context.Background(), graph.EvaluateMergeParams{
		Attempt: attempt.ID,
	}, env.keys.PrivateKey)
	if err != nil || verdict.Decision != specv1.VerdictDecisionMerge {
		t.Fatalf("verdict = %+v, %v", verdict, err)
	}
}
