package graph_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mindfire-test/meiosis/internal/graph"
	"github.com/mindfire-test/meiosis/internal/policy"
	"github.com/mindfire-test/meiosis/pkg/crypto"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

func TestSignAndVerifyVerdict(t *testing.T) {
	keys, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	v := specv1.Verdict{
		Attempt:   "att_" + strings.Repeat("a", 52),
		Decision:  specv1.VerdictDecisionMerge,
		DecidedBy: graph.PolicyPrincipal,
		PolicyRef: policy.BuiltinRef,
		PolicyIn:  json.RawMessage(`{"attempt":{"id":"att_1"}}`),
		Risk:      specv1.Risk{},
		Rationale: "ok",
		DecidedAt: time.Unix(1_700_000_000, 0).UTC(),
	}
	signed, err := graph.SignVerdict(v, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = graph.VerifyVerdict(signed, keys.PublicKey); err != nil {
		t.Fatalf("VerifyVerdict() = %v", err)
	}

	tampered := signed
	tampered.Rationale = "changed"
	if err = graph.VerifyVerdict(tampered, keys.PublicKey); !errors.Is(err, graph.ErrVerdictSignature) {
		t.Fatalf("tampered rationale: %v, want ErrVerdictSignature", err)
	}

	other, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err = graph.VerifyVerdict(signed, other.PublicKey); !errors.Is(err, graph.ErrVerdictSignature) {
		t.Fatalf("wrong key: %v, want ErrVerdictSignature", err)
	}
}

func TestSignVerdictIsDeterministic(t *testing.T) {
	keys, _ := crypto.GenerateKeyPair()
	v := specv1.Verdict{
		Attempt: "att_" + strings.Repeat("b", 52), Decision: specv1.VerdictDecisionReject,
		DecidedBy: "human:lakin", PolicyRef: graph.HumanReviewPolicyRef,
		PolicyIn: json.RawMessage(`{}`), Rationale: "no", DecidedAt: time.Unix(1, 0).UTC(),
	}
	a, err := graph.SignVerdict(v, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	b, err := graph.SignVerdict(v, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if a.Signature != b.Signature {
		t.Fatal("SignVerdict was not deterministic")
	}
}

func TestEvaluateMergeMergesWithIndependentEvidence(t *testing.T) {
	env := newAttemptEnv(t)
	attempt := env.open(t, env.intent(t, specv1.ScopeModeEnforce))
	if _, err := env.write(attempt, "src/a.go", "package a"); err != nil {
		t.Fatal(err)
	}
	res, err := env.store.CommitAttempt(context.Background(), graph.CommitParams{
		Attempt: attempt.ID, Author: "agent:impl", Model: "m", ModelVer: "1", Tools: []string{"t"},
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = env.store.SubmitEvidence(context.Background(), graph.SubmitEvidenceParams{
		Attempt: attempt.ID, Producer: "agent:ci", World: res.Attempt.World,
		Kind: specv1.EvidenceKindTestRun, Outcome: specv1.EvidenceOutcomePass,
		Payload: json.RawMessage(`{"passed":1}`), Footprint: []string{"src/a.go"},
	}, env.keys.PrivateKey); err != nil {
		t.Fatal(err)
	}

	verdict, err := env.store.EvaluateMerge(context.Background(), graph.EvaluateMergeParams{
		Attempt: attempt.ID,
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if verdict.Decision != specv1.VerdictDecisionMerge {
		t.Fatalf("decision = %s (%s), want merge", verdict.Decision, verdict.Rationale)
	}
	if verdict.PolicyRef != policy.BuiltinRef || verdict.DecidedBy != graph.PolicyPrincipal {
		t.Fatalf("verdict = %+v", verdict)
	}
	if verdict.World == nil || *verdict.World != res.Attempt.World {
		t.Fatalf("verdict world = %v, want the attempt's world %s", verdict.World, res.Attempt.World.Short())
	}
	if err = graph.VerifyVerdict(verdict, env.keys.PublicKey); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(verdict.PolicyIn) || len(verdict.PolicyIn) == 0 {
		t.Fatal("policy_in missing")
	}
}

func TestEvaluateMergeEscalatesWithoutIndependentEvidence(t *testing.T) {
	env := newAttemptEnv(t)
	attempt := env.open(t, env.intent(t, specv1.ScopeModeEnforce))
	if _, err := env.write(attempt, "src/a.go", "x"); err != nil {
		t.Fatal(err)
	}
	res, err := env.store.CommitAttempt(context.Background(), graph.CommitParams{
		Attempt: attempt.ID, Author: "agent:impl", Model: "m", ModelVer: "1", Tools: []string{"t"},
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	// Author-produced evidence must not unlock a merge.
	if _, err = env.store.SubmitEvidence(context.Background(), graph.SubmitEvidenceParams{
		Attempt: attempt.ID, Producer: "agent:impl", World: res.Attempt.World,
		Kind: specv1.EvidenceKindTestRun, Outcome: specv1.EvidenceOutcomePass,
		Payload: json.RawMessage(`{"passed":1}`),
	}, env.keys.PrivateKey); err != nil {
		t.Fatal(err)
	}

	verdict, err := env.store.EvaluateMerge(context.Background(), graph.EvaluateMergeParams{
		Attempt: attempt.ID,
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if verdict.Decision != specv1.VerdictDecisionEscalate {
		t.Fatalf("decision = %s, want escalate", verdict.Decision)
	}
}

func TestEvaluateMergeFailsClosedOnBrokenPolicy(t *testing.T) {
	env := newAttemptEnv(t)
	attempt := env.open(t, env.intent(t, specv1.ScopeModeEnforce))

	verdict, err := env.store.EvaluateMerge(context.Background(), graph.EvaluateMergeParams{
		Attempt: attempt.ID,
		Engine:  brokenEngine{},
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if verdict.Decision != specv1.VerdictDecisionEscalate {
		t.Fatalf("decision = %s, want escalate on broken policy", verdict.Decision)
	}
	if !strings.Contains(verdict.Rationale, "could not be evaluated") && !strings.Contains(verdict.Rationale, "broken") {
		t.Fatalf("rationale = %q, want a policy-error explanation", verdict.Rationale)
	}
}

type brokenEngine struct{}

func (brokenEngine) Ref() string { return "broken@v0" }
func (brokenEngine) Evaluate(context.Context, policy.Input) (policy.Result, error) {
	return policy.Result{}, errors.New("broken")
}

func TestReviewRestrictions(t *testing.T) {
	env := newAttemptEnv(t)
	attempt := env.open(t, env.intent(t, specv1.ScopeModeEnforce))
	// No evidence → escalate, so a human may review.
	if _, err := env.store.EvaluateMerge(context.Background(), graph.EvaluateMergeParams{
		Attempt: attempt.ID,
	}, env.keys.PrivateKey); err != nil {
		t.Fatal(err)
	}

	t.Run("agent cannot review", func(t *testing.T) {
		_, err := env.store.ReviewVerdict(context.Background(), graph.ReviewParams{
			Attempt: attempt.ID, Reviewer: "agent:ci", Approve: true, Rationale: "looks fine",
		}, env.keys.PrivateKey)
		if !errors.Is(err, graph.ErrReviewerNotHuman) {
			t.Fatalf("error = %v, want ErrReviewerNotHuman", err)
		}
	})

	t.Run("author cannot review", func(t *testing.T) {
		// Author is agent:impl; make a human author attempt to check the rule
		// against a human: principal that matches the attempt author.
		intent, err := env.store.CreateIntent(context.Background(), graph.CreateIntentParams{
			Repo: "r", Title: "t", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
			Scope: specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce}, CreatedBy: "human:lakin",
		}, env.keys.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		authored, err := env.store.OpenAttempt(context.Background(), graph.OpenAttemptParams{
			Intent: intent.ID, Author: "human:lakin",
		}, env.keys.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = env.store.EvaluateMerge(context.Background(), graph.EvaluateMergeParams{
			Attempt: authored.ID,
		}, env.keys.PrivateKey); err != nil {
			t.Fatal(err)
		}
		_, err = env.store.ReviewVerdict(context.Background(), graph.ReviewParams{
			Attempt: authored.ID, Reviewer: "human:lakin", Approve: true, Rationale: "self",
		}, env.keys.PrivateKey)
		if !errors.Is(err, graph.ErrReviewerIsAuthor) {
			t.Fatalf("error = %v, want ErrReviewerIsAuthor", err)
		}
	})

	t.Run("human may approve escalate", func(t *testing.T) {
		verdict, err := env.store.ReviewVerdict(context.Background(), graph.ReviewParams{
			Attempt: attempt.ID, Reviewer: "human:lakin", Approve: true, Rationale: "looks fine",
		}, env.keys.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		if verdict.Decision != specv1.VerdictDecisionMerge || verdict.PolicyRef != graph.HumanReviewPolicyRef {
			t.Fatalf("verdict = %+v", verdict)
		}
		if verdict.World == nil || *verdict.World != attempt.World {
			t.Fatalf("review world = %v, want the attempt's world", verdict.World)
		}
		latest, err := env.store.LatestVerdict(context.Background(), attempt.ID)
		if err != nil || latest.Signature != verdict.Signature {
			t.Fatalf("LatestVerdict = %+v, %v", latest, err)
		}
	})
}

func TestReviewRefusesAnEscalationDecidedOnAnEarlierWorld(t *testing.T) {
	env := newAttemptEnv(t)
	ctx := context.Background()
	attempt := env.open(t, env.intent(t, specv1.ScopeModeEnforce))
	commit := func(path string) {
		t.Helper()
		if _, err := env.write(attempt, path, "x"); err != nil {
			t.Fatal(err)
		}
		if _, err := env.store.CommitAttempt(ctx, graph.CommitParams{
			Attempt: attempt.ID, Author: "agent:impl", Model: "m", ModelVer: "1", Tools: []string{"t"},
		}, env.keys.PrivateKey); err != nil {
			t.Fatal(err)
		}
	}
	commit("src/a.go")
	escalated, err := env.store.EvaluateMerge(ctx, graph.EvaluateMergeParams{Attempt: attempt.ID}, env.keys.PrivateKey)
	if err != nil || escalated.Decision != specv1.VerdictDecisionEscalate {
		t.Fatalf("verdict = %+v, %v; want escalate", escalated, err)
	}
	commit("src/b.go")

	_, err = env.store.ReviewVerdict(ctx, graph.ReviewParams{
		Attempt: attempt.ID, Reviewer: "human:lakin", Approve: true, Rationale: "approving what I saw",
	}, env.keys.PrivateKey)
	if !errors.Is(err, graph.ErrNotEscalated) {
		t.Fatalf("error = %v, want ErrNotEscalated for a review of an earlier world", err)
	}
}

func TestReviewCannotOverrideReject(t *testing.T) {
	env := newAttemptEnv(t)
	// Warn mode records a scope violation without refusing the write.
	intent, err := env.store.CreateIntent(context.Background(), graph.CreateIntentParams{
		Repo: "r", Title: "t", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope:     specv1.Scope{Allow: []string{"src/**"}, Mode: specv1.ScopeModeWarn},
		CreatedBy: "human:lakin",
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := env.store.OpenAttempt(context.Background(), graph.OpenAttemptParams{
		Intent: intent.ID, Author: "agent:impl",
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = env.store.WriteFile(context.Background(), graph.WriteParams{
		Attempt: attempt.ID, Author: "agent:impl", Path: "outside.go", Content: []byte("x"),
	}, env.keys.PrivateKey); err != nil {
		t.Fatal(err)
	}

	verdict, err := env.store.EvaluateMerge(context.Background(), graph.EvaluateMergeParams{
		Attempt: attempt.ID,
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if verdict.Decision != specv1.VerdictDecisionReject {
		t.Fatalf("decision = %s, want reject", verdict.Decision)
	}

	_, err = env.store.ReviewVerdict(context.Background(), graph.ReviewParams{
		Attempt: attempt.ID, Reviewer: "human:lakin", Approve: true, Rationale: "override",
	}, env.keys.PrivateKey)
	if !errors.Is(err, graph.ErrNotEscalated) {
		t.Fatalf("error = %v, want ErrNotEscalated", err)
	}
}

func TestStandingForFreshAndStale(t *testing.T) {
	env := newAttemptEnv(t)
	attempt := env.open(t, env.intent(t, specv1.ScopeModeEnforce))
	if _, err := env.write(attempt, "src/a.go", "one"); err != nil {
		t.Fatal(err)
	}
	first, err := env.store.CommitAttempt(context.Background(), graph.CommitParams{
		Attempt: attempt.ID, Author: "agent:impl", Model: "m", ModelVer: "1", Tools: []string{"t"},
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = env.store.SubmitEvidence(context.Background(), graph.SubmitEvidenceParams{
		Attempt: attempt.ID, Producer: "agent:ci", World: first.Attempt.World,
		Kind: specv1.EvidenceKindTestRun, Outcome: specv1.EvidenceOutcomePass,
		Payload: json.RawMessage(`{"passed":1}`), Footprint: []string{"src/a.go"},
	}, env.keys.PrivateKey); err != nil {
		t.Fatal(err)
	}

	standing, err := env.store.StandingFor(context.Background(), attempt.ID)
	if err != nil || len(standing) != 1 || standing[0].Standing != graph.StandingFresh {
		t.Fatalf("standing after first commit = %+v, %v", standing, err)
	}

	if _, err = env.write(first.Attempt, "src/a.go", "two"); err != nil {
		t.Fatal(err)
	}
	if _, err = env.store.CommitAttempt(context.Background(), graph.CommitParams{
		Attempt: attempt.ID, Author: "agent:impl", Model: "m", ModelVer: "1", Tools: []string{"t"},
	}, env.keys.PrivateKey); err != nil {
		t.Fatal(err)
	}

	standing, err = env.store.StandingFor(context.Background(), attempt.ID)
	if err != nil || len(standing) != 1 || standing[0].Standing != graph.StandingStale {
		t.Fatalf("standing after edit = %+v, %v", standing, err)
	}
	if len(standing[0].Reasons) == 0 || standing[0].Reasons[0].Path != "src/a.go" {
		t.Fatalf("reasons = %+v", standing[0].Reasons)
	}

	why, err := env.store.MergeWhyFor(context.Background(), attempt.ID)
	if err != nil || why.Verdict != nil || len(why.Evidence) != 1 {
		t.Fatalf("MergeWhyFor without verdict = %+v, %v", why, err)
	}
}

func TestVerdictsAreImmutableAndOrdered(t *testing.T) {
	env := newAttemptEnv(t)
	attempt := env.open(t, env.intent(t, specv1.ScopeModeEnforce))
	first, err := env.store.EvaluateMerge(context.Background(), graph.EvaluateMergeParams{
		Attempt: attempt.ID,
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	second, err := env.store.ReviewVerdict(context.Background(), graph.ReviewParams{
		Attempt: attempt.ID, Reviewer: "human:lakin", Approve: false, Rationale: "needs work",
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	all, err := env.store.ListVerdicts(context.Background(), attempt.ID)
	if err != nil || len(all) != 2 {
		t.Fatalf("ListVerdicts = %d, %v", len(all), err)
	}
	if all[0].Signature != first.Signature || all[1].Signature != second.Signature {
		t.Fatalf("order = %+v", all)
	}
	latest, err := env.store.LatestVerdict(context.Background(), attempt.ID)
	if err != nil || latest.Decision != specv1.VerdictDecisionReject {
		t.Fatalf("LatestVerdict = %+v, %v", latest, err)
	}
}

func TestEvaluateMergeRejectsEmptyAttempt(t *testing.T) {
	env := newAttemptEnv(t)
	_, err := env.store.EvaluateMerge(context.Background(), graph.EvaluateMergeParams{}, env.keys.PrivateKey)
	if !errors.Is(err, graph.ErrInvalidParams) {
		t.Fatalf("error = %v, want ErrInvalidParams", err)
	}
}
