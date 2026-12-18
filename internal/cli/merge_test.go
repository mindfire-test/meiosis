package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mindfire-test/meiosis/internal/graph"
	"github.com/mindfire-test/meiosis/pkg/crypto"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/storage/sqlite"
)

// mergeReadyRepo is an attempt with independent passing test evidence and no
// scope violations, so the built-in policy merges it.
func mergeReadyRepo(t *testing.T) (root string, attempt specv1.Attempt) {
	t.Helper()
	root = initRepo(t)
	execute(t, "init", "--repo", root, "--ide", "none")

	backend, err := sqlite.Open(filepath.Join(root, ".meiosis", "meiosisd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	store := graph.NewStore(backend)
	keys, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	intent, err := store.CreateIntent(ctx, graph.CreateIntentParams{
		Repo: root, Title: "Add feature", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope: specv1.Scope{Allow: []string{"src/**"}, Mode: specv1.ScopeModeEnforce}, CreatedBy: "human:lakin",
	}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err = store.OpenAttempt(ctx, graph.OpenAttemptParams{Intent: intent.ID, Author: "agent:impl"}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.WriteFile(ctx, graph.WriteParams{
		Attempt: attempt.ID, Author: "agent:impl", Path: "src/a.go", Content: []byte("package a"),
	}, keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
	res, err := store.CommitAttempt(ctx, graph.CommitParams{
		Attempt: attempt.ID, Author: "agent:impl", Model: "m", ModelVer: "1",
	}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	attempt = res.Attempt
	if _, err = store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
		Attempt: attempt.ID, Producer: "agent:ci", World: attempt.World,
		Kind: specv1.EvidenceKindTestRun, Outcome: specv1.EvidenceOutcomePass,
		Payload: json.RawMessage(`{"passed":1}`), Footprint: []string{"src/a.go"},
	}, keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
	return root, attempt
}

func TestMergeRequestStatusWhy(t *testing.T) {
	root, attempt := mergeReadyRepo(t)

	out := execute(t, "merge", "request", attempt.ID, "--repo", root)
	if !strings.Contains(out, "decision   merge") || !strings.Contains(out, "builtin/default@v1") {
		t.Fatalf("merge request = %q", out)
	}

	status := execute(t, "merge", "status", attempt.ID[:12], "--repo", root)
	if !strings.Contains(status, "decision   merge") {
		t.Fatalf("merge status = %q", status)
	}

	why := execute(t, "merge", "why", attempt.ID, "--repo", root, "--format", "json")
	var payload map[string]any
	if err := json.Unmarshal([]byte(why), &payload); err != nil {
		t.Fatalf("why json: %v\n%s", err, why)
	}
	if payload["verdict"] == nil {
		t.Fatalf("why missing verdict: %s", why)
	}
	if !strings.Contains(why, `"standing": "fresh"`) && !strings.Contains(why, `"standing":"fresh"`) {
		t.Fatalf("why missing fresh standing: %s", why)
	}
	if !strings.Contains(why, "policy_in") && !strings.Contains(why, "policy_ref") {
		// policy_in is top-level; policy_ref is inside verdict
		t.Fatalf("why missing policy details: %s", why)
	}
}

func TestMergeWhyShowsPolicyAndStandingText(t *testing.T) {
	root, attempt := mergeReadyRepo(t)
	_ = execute(t, "merge", "request", attempt.ID, "--repo", root)

	why := execute(t, "merge", "why", attempt.ID, "--repo", root)
	for _, want := range []string{"decision merge", "policy   builtin/default@v1", "STANDING", "fresh", "test-run"} {
		if !strings.Contains(why, want) {
			t.Fatalf("merge why missing %q:\n%s", want, why)
		}
	}
}

func TestReviewApproveEscalatedAttempt(t *testing.T) {
	root := initRepo(t)
	execute(t, "init", "--repo", root, "--ide", "none")

	backend, err := sqlite.Open(filepath.Join(root, ".meiosis", "meiosisd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	store := graph.NewStore(backend)
	keys, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	intent, err := store.CreateIntent(ctx, graph.CreateIntentParams{
		Repo: root, Title: "t", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope: specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce}, CreatedBy: "human:lakin",
	}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := store.OpenAttempt(ctx, graph.OpenAttemptParams{Intent: intent.ID, Author: "agent:impl"}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	// No evidence → escalate.
	if _, err = store.EvaluateMerge(ctx, graph.EvaluateMergeParams{Attempt: attempt.ID}, keys.PrivateKey); err != nil {
		t.Fatal(err)
	}

	out := execute(t, "review", "approve", attempt.ID, "--repo", root, "--reason", "looks fine")
	if !strings.Contains(out, "decision   merge") || !strings.Contains(out, "review/human@v1") {
		t.Fatalf("review approve = %q", out)
	}

	rejectRoot := initRepo(t)
	execute(t, "init", "--repo", rejectRoot, "--ide", "none")
	backend2, err := sqlite.Open(filepath.Join(rejectRoot, ".meiosis", "meiosisd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend2.Close() }()
	store2 := graph.NewStore(backend2)
	intent2, err := store2.CreateIntent(ctx, graph.CreateIntentParams{
		Repo: rejectRoot, Title: "t", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope: specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce}, CreatedBy: "human:lakin",
	}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	attempt2, err := store2.OpenAttempt(ctx, graph.OpenAttemptParams{Intent: intent2.ID, Author: "agent:impl"}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store2.EvaluateMerge(ctx, graph.EvaluateMergeParams{Attempt: attempt2.ID}, keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
	out = execute(t, "review", "reject", attempt2.ID, "--repo", rejectRoot, "--reason", "needs tests")
	if !strings.Contains(out, "decision   reject") {
		t.Fatalf("review reject = %q", out)
	}
}

func TestReviewRequiresReason(t *testing.T) {
	root, attempt := mergeReadyRepo(t)
	cmd := New(nil)
	var output strings.Builder
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	cmd.SetArgs([]string{"review", "approve", attempt.ID, "--repo", root})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected --reason to be required")
	}
}
