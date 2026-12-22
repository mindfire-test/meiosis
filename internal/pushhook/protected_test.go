package pushhook

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mindfire-test/meiosis/internal/graph"
	"github.com/mindfire-test/meiosis/pkg/crypto"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/storage/sqlite"
)

func protectedSession(t *testing.T, protectMain bool) (*session, *graph.Store, crypto.KeyPair, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := "strict: false\nsecrets: warn\n"
	if protectMain {
		cfg += "protect:\n  - refs/heads/main\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	backend, err := sqlite.Open(filepath.Join(dir, "meiosisd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	keys, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	store := graph.NewStore(backend)
	s := &session{
		env:   Env{DB: filepath.Join(dir, "meiosisd.db"), Repo: "r", Signer: "human:tester"},
		store: store, backend: backend,
	}
	return s, store, keys, dir
}

func seedMergeReady(t *testing.T, store *graph.Store, keys crypto.KeyPair) (specv1.Attempt, specv1.WorldHash) {
	t.Helper()
	ctx := context.Background()
	intent, err := store.CreateIntent(ctx, graph.CreateIntentParams{
		Repo: "r", Title: "t", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope: specv1.Scope{Allow: []string{"src/**"}, Mode: specv1.ScopeModeEnforce}, CreatedBy: "human:lakin",
	}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := store.OpenAttempt(ctx, graph.OpenAttemptParams{Intent: intent.ID, Author: "agent:impl"}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.WriteFile(ctx, graph.WriteParams{
		Attempt: attempt.ID, Author: "agent:impl", Path: "src/a.go", Content: []byte("x"),
	}, keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
	res, err := store.CommitAttempt(ctx, graph.CommitParams{Attempt: attempt.ID, Author: "agent:impl"}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
		Attempt: attempt.ID, Producer: "agent:ci", World: res.Attempt.World,
		Kind: specv1.EvidenceKindTestRun, Outcome: specv1.EvidenceOutcomePass,
		Payload: json.RawMessage(`{"passed":1}`), Footprint: []string{"src/a.go"},
	}, keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
	verdict, err := store.EvaluateMerge(ctx, graph.EvaluateMergeParams{Attempt: attempt.ID}, keys.PrivateKey)
	if err != nil || verdict.Decision != specv1.VerdictDecisionMerge {
		t.Fatalf("verdict = %+v, %v", verdict, err)
	}
	return res.Attempt, res.Attempt.World
}

func TestCheckProtectedRefUnprotectedIsNoop(t *testing.T) {
	s, store, keys, _ := protectedSession(t, false)
	attempt, world := seedMergeReady(t, store, keys)
	got := s.checkProtectedRef(context.Background(), plan{
		Ref: "refs/heads/main", World: world, New: "abc",
	})
	if len(got) != 0 {
		t.Fatalf("unprotected reasons = %v (attempt %s)", got, attempt.ID)
	}
}

func TestCheckProtectedRefRejectsUnreviewed(t *testing.T) {
	s, store, keys, _ := protectedSession(t, true)
	ctx := context.Background()
	intent, err := store.CreateIntent(ctx, graph.CreateIntentParams{
		Repo: "r", Title: "t", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope: specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce}, CreatedBy: "human:lakin",
	}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := store.OpenAttempt(ctx, graph.OpenAttemptParams{Intent: intent.ID, Author: "agent:impl"}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.WriteFile(ctx, graph.WriteParams{
		Attempt: attempt.ID, Author: "agent:impl", Path: "a.go", Content: []byte("x"),
	}, keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
	res, err := store.CommitAttempt(ctx, graph.CommitParams{Attempt: attempt.ID, Author: "agent:impl"}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	reasons := s.checkProtectedRef(ctx, plan{Ref: "refs/heads/main", World: res.Attempt.World, New: "n"})
	if len(reasons) != 1 || !strings.Contains(reasons[0], "requires a merge verdict") {
		t.Fatalf("reasons = %v", reasons)
	}
}

func TestCheckProtectedRefRejectsMissingAttempt(t *testing.T) {
	s, _, _, _ := protectedSession(t, true)
	world := specv1.MustParseWorldHash(strings.Repeat("ab", 32))
	reasons := s.checkProtectedRef(context.Background(), plan{Ref: "refs/heads/main", World: world, New: "n"})
	if len(reasons) != 1 || !strings.Contains(reasons[0], "no attempt produced world") {
		t.Fatalf("reasons = %v", reasons)
	}
}

func TestCheckProtectedRefAcceptsMergeVerdict(t *testing.T) {
	s, store, keys, _ := protectedSession(t, true)
	attempt, world := seedMergeReady(t, store, keys)
	base := attempt.BaseWorld
	reasons := s.checkProtectedRef(context.Background(), plan{
		Ref: "refs/heads/main", World: world, BaseWorld: &base, New: "n",
	})
	if len(reasons) != 0 {
		t.Fatalf("reasons = %v", reasons)
	}
}

func TestCheckProtectedRefRebaseRequired(t *testing.T) {
	s, store, keys, _ := protectedSession(t, true)
	attempt, world := seedMergeReady(t, store, keys)
	other := specv1.MustParseWorldHash(strings.Repeat("cd", 32))
	reasons := s.checkProtectedRef(context.Background(), plan{
		Ref: "refs/heads/main", World: world, BaseWorld: &other, New: "n",
	})
	if len(reasons) != 1 || !strings.Contains(reasons[0], "rebase required") {
		t.Fatalf("reasons = %v (attempt base %s)", reasons, attempt.BaseWorld.Short())
	}
}

func TestCheckProtectedRefRejectsAWorldCommittedAfterTheVerdict(t *testing.T) {
	s, store, keys, _ := protectedSession(t, true)
	ctx := context.Background()
	attempt, _ := seedMergeReady(t, store, keys)
	// A file outside the evidence footprint changes, so the test run carries
	// over to the new world, but nobody decided on that world.
	if _, err := store.WriteFile(ctx, graph.WriteParams{
		Attempt: attempt.ID, Author: "agent:impl", Path: "src/b.go", Content: []byte("unreviewed"),
	}, keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
	res, err := store.CommitAttempt(ctx, graph.CommitParams{Attempt: attempt.ID, Author: "agent:impl"}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	reasons := s.checkProtectedRef(ctx, plan{
		Ref: "refs/heads/main", World: res.Attempt.World, BaseWorld: &attempt.BaseWorld, New: "n",
	})
	if len(reasons) != 1 || !strings.Contains(reasons[0], "was not decided on it") {
		t.Fatalf("reasons = %v", reasons)
	}

	if _, err = store.EvaluateMerge(ctx, graph.EvaluateMergeParams{Attempt: attempt.ID}, keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if reasons = s.checkProtectedRef(ctx, plan{
		Ref: "refs/heads/main", World: res.Attempt.World, BaseWorld: &attempt.BaseWorld, New: "n",
	}); len(reasons) != 0 {
		t.Fatalf("after a merge request on the new world, reasons = %v", reasons)
	}
}

// supersedeTestRun replaces the attempt's passing test run with a new record
// from the same producer, as a CI re-run after the merge verdict would.
func supersedeTestRun(t *testing.T, store *graph.Store, keys crypto.KeyPair, attempt specv1.Attempt, outcome specv1.EvidenceOutcome) {
	t.Helper()
	ctx := context.Background()
	records, err := store.ListEvidence(ctx, attempt.ID)
	if err != nil || len(records) != 1 {
		t.Fatalf("evidence = %+v, %v", records, err)
	}
	if _, err = store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
		Attempt: attempt.ID, Producer: "agent:ci", World: attempt.World,
		Kind: specv1.EvidenceKindTestRun, Outcome: outcome,
		Payload: json.RawMessage(`{"passed":1}`), Footprint: []string{"src/a.go"}, Supersedes: records[0].ID,
	}, keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
}

func TestCheckProtectedRefStaleEvidence(t *testing.T) {
	s, store, keys, _ := protectedSession(t, true)
	attempt, world := seedMergeReady(t, store, keys)
	supersedeTestRun(t, store, keys, attempt, specv1.EvidenceOutcomeFail)

	reasons := s.checkProtectedRef(context.Background(), plan{
		Ref: "refs/heads/main", World: world, BaseWorld: &attempt.BaseWorld, New: "n",
	})
	if len(reasons) != 1 || !strings.Contains(reasons[0], "is superseded and no longer counts") {
		t.Fatalf("reasons = %v", reasons)
	}
}

func TestCheckProtectedRefAcceptsWhenAFreshRunReplacesTheOriginal(t *testing.T) {
	s, store, keys, _ := protectedSession(t, true)
	attempt, world := seedMergeReady(t, store, keys)
	supersedeTestRun(t, store, keys, attempt, specv1.EvidenceOutcomePass)

	reasons := s.checkProtectedRef(context.Background(), plan{
		Ref: "refs/heads/main", World: world, BaseWorld: &attempt.BaseWorld, New: "n",
	})
	if len(reasons) != 0 {
		t.Fatalf("reasons = %v", reasons)
	}
}
