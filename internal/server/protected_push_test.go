package server_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mindfire-test/meiosis/internal/graph"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

func protectMain(t *testing.T, e *env) {
	t.Helper()
	path := filepath.Join(e.root, ".meiosis", "config.yaml")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err = f.WriteString("\nprotect:\n  - refs/heads/main\n"); err != nil {
		t.Fatal(err)
	}
}

// approvedAttempt records an attempt whose world is exactly files, with an
// independent passing test run and a policy merge verdict.
func approvedAttempt(t *testing.T, e *env, files map[string]string) specv1.Attempt {
	t.Helper()
	ctx := context.Background()
	key := e.human.PrivateKey
	intent, err := e.store.CreateIntent(ctx, graph.CreateIntentParams{
		Repo: "proj", Title: "t", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope: specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce}, CreatedBy: "human:tester",
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := e.store.OpenAttempt(ctx, graph.OpenAttemptParams{Intent: intent.ID, Author: "agent:impl"}, key)
	if err != nil {
		t.Fatal(err)
	}
	for path, content := range files {
		if _, err = e.store.WriteFile(ctx, graph.WriteParams{
			Attempt: attempt.ID, Author: "agent:impl", Path: path, Content: []byte(content),
		}, key); err != nil {
			t.Fatal(err)
		}
	}
	res, err := e.store.CommitAttempt(ctx, graph.CommitParams{Attempt: attempt.ID, Author: "agent:impl"}, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
		Attempt: attempt.ID, Producer: "agent:ci", World: res.Attempt.World,
		Kind: specv1.EvidenceKindTestRun, Outcome: specv1.EvidenceOutcomePass,
		Payload: json.RawMessage(`{"passed":1}`),
	}, key); err != nil {
		t.Fatal(err)
	}
	verdict, err := e.store.EvaluateMerge(ctx, graph.EvaluateMergeParams{Attempt: attempt.ID}, key)
	if err != nil || verdict.Decision != specv1.VerdictDecisionMerge {
		t.Fatalf("verdict = %+v, %v", verdict, err)
	}
	return res.Attempt
}

func TestPushToAProtectedRefWithAMergeVerdictMarksTheAttemptAndIntentMerged(t *testing.T) {
	e := newEnv(t, options{unauthenticated: true})
	protectMain(t, e)
	files := map[string]string{"src/a.go": "package a\n"}
	attempt := approvedAttempt(t, e, files)

	w := e.workdir()
	for path, content := range files {
		w.write(path, content)
	}
	w.commit("deliver the approved attempt")
	w.git("remote", "add", "origin", e.repoURL)
	out, err := w.push("", "origin", "main")
	if err != nil {
		t.Fatalf("push of an approved world to a protected ref: %v\n%s", err, out)
	}
	if !strings.Contains(out, "now merged") {
		t.Fatalf("push output does not report the merge:\n%s", out)
	}

	ctx := context.Background()
	got, err := e.store.GetAttempt(ctx, attempt.ID)
	if err != nil || got.Status != specv1.AttemptStatusMerged {
		t.Fatalf("attempt = %+v, %v; want status merged", got, err)
	}
	view, err := e.store.GetIntentView(ctx, attempt.Intent)
	if err != nil || view.CurrentStatus != specv1.IntentStatusMerged {
		t.Fatalf("intent = %+v, %v; want status merged", view, err)
	}
}

func TestPushOfAnUnreviewedTreeToAProtectedRefIsRefused(t *testing.T) {
	e := newEnv(t, options{unauthenticated: true})
	protectMain(t, e)
	approvedAttempt(t, e, map[string]string{"src/a.go": "package a\n"})

	w := e.workdir()
	w.write("src/a.go", "package a // not what was reviewed\n")
	w.commit("unreviewed")
	w.git("remote", "add", "origin", e.repoURL)
	out, err := w.push("", "origin", "main")
	if err == nil {
		t.Fatalf("an unreviewed push to a protected ref succeeded:\n%s", out)
	}
	if !strings.Contains(out, "protected ref requires a merge verdict") {
		t.Fatalf("refusal does not name the missing requirement:\n%s", out)
	}
	if n := len(e.refUpdates()); n != 0 {
		t.Fatalf("a refused push recorded %d ref updates", n)
	}
}
