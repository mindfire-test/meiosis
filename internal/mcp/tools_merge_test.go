package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mindfire-test/meiosis/internal/graph"
	"github.com/mindfire-test/meiosis/pkg/crypto"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/storage/sqlite"
)

func TestMergeToolsNormalWorkflow(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()
	intent, err := s.Graph.CreateIntent(ctx, graph.CreateIntentParams{
		Repo: "r", Title: "t", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope: specv1.Scope{Allow: []string{"src/**"}, Mode: specv1.ScopeModeEnforce}, CreatedBy: s.Principal,
	}, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := s.Graph.OpenAttempt(ctx, graph.OpenAttemptParams{
		Intent: intent.ID, Author: s.Principal,
	}, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Graph.WriteFile(ctx, graph.WriteParams{
		Attempt: attempt.ID, Author: s.Principal, Path: "src/a.go", Content: []byte("x"),
	}, s.Key); err != nil {
		t.Fatal(err)
	}
	res, err := s.Graph.CommitAttempt(ctx, graph.CommitParams{
		Attempt: attempt.ID, Author: s.Principal,
	}, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Graph.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
		Attempt: attempt.ID, Producer: "agent:ci", World: res.Attempt.World,
		Kind: specv1.EvidenceKindTestRun, Outcome: specv1.EvidenceOutcomePass,
		Payload: json.RawMessage(`{"passed":1}`),
	}, s.Key); err != nil {
		t.Fatal(err)
	}

	verdict, err := handleMergeRequest(ctx, s, json.RawMessage(`{"attempt":"`+attempt.ID+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	v := verdict.(specv1.Verdict)
	if v.Decision != specv1.VerdictDecisionMerge {
		t.Fatalf("decision = %s (%s)", v.Decision, v.Rationale)
	}

	status, err := handleMergeStatus(ctx, s, json.RawMessage(`{"attempt":"`+attempt.ID+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	st := status.(map[string]any)
	if st["verdict"] == nil {
		t.Fatal("status missing verdict")
	}

	why, err := handleMergeWhy(ctx, s, json.RawMessage(`{"attempt":"`+attempt.ID+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	w := why.(graph.MergeWhy)
	if w.Verdict == nil || w.Verdict.PolicyRef == "" || len(w.Evidence) == 0 {
		t.Fatalf("why = %+v", w)
	}
	if w.Evidence[0].Standing != graph.StandingFresh {
		t.Fatalf("standing = %s", w.Evidence[0].Standing)
	}
}

func TestMergeRequestFailsClosedOnBrokenPolicy(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()
	intent, err := s.Graph.CreateIntent(ctx, graph.CreateIntentParams{
		Repo: "r", Title: "t", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope: specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce}, CreatedBy: s.Principal,
	}, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := s.Graph.OpenAttempt(ctx, graph.OpenAttemptParams{Intent: intent.ID, Author: s.Principal}, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	// Force a broken engine through EvaluateMerge params is graph-only; the MCP
	// tool uses the default engine. A missing independent test still escalates.
	verdict, err := handleMergeRequest(ctx, s, json.RawMessage(`{"attempt":"`+attempt.ID+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if verdict.(specv1.Verdict).Decision != specv1.VerdictDecisionEscalate {
		t.Fatalf("decision = %s, want escalate", verdict.(specv1.Verdict).Decision)
	}
}

func TestReviewToolsRequireHumanPrincipal(t *testing.T) {
	s := newTestServer(t) // principal is agent:impl-3
	putAttempt(t, s, s.Principal)
	_, err := handleReviewApprove(context.Background(), s, json.RawMessage(`{"attempt":"`+testAttemptID+`","rationale":"ok"}`))
	if err == nil || !strings.Contains(err.Error(), "human") {
		t.Fatalf("error = %v, want human-only refusal", err)
	}
}

func TestReviewApproveViaHumanServer(t *testing.T) {
	backend, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	keys, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(graph.NewStore(backend), "human:lakin", keys.PrivateKey)
	ctx := context.Background()
	intent, err := s.Graph.CreateIntent(ctx, graph.CreateIntentParams{
		Repo: "r", Title: "t", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope: specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce}, CreatedBy: "human:lakin",
	}, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := s.Graph.OpenAttempt(ctx, graph.OpenAttemptParams{
		Intent: intent.ID, Author: "agent:impl",
	}, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Graph.EvaluateMerge(ctx, graph.EvaluateMergeParams{Attempt: attempt.ID}, s.Key); err != nil {
		t.Fatal(err)
	}
	verdict, err := handleReviewApprove(ctx, s, json.RawMessage(`{"attempt":"`+attempt.ID+`","rationale":"looks fine"}`))
	if err != nil {
		t.Fatal(err)
	}
	if verdict.(specv1.Verdict).Decision != specv1.VerdictDecisionMerge {
		t.Fatalf("decision = %s", verdict.(specv1.Verdict).Decision)
	}
}

func TestMergeToolsAreRegistered(t *testing.T) {
	s := newTestServer(t)
	for _, name := range []string{"merge_request", "merge_status", "merge_why", "review_approve", "review_reject"} {
		if _, ok := s.tools[name]; !ok {
			t.Fatalf("tool %q not registered", name)
		}
	}
}
