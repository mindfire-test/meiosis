package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mindfire-test/meiosis/internal/graph"
	"github.com/mindfire-test/meiosis/pkg/crypto"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/storage/sqlite"
)

// seededRepo initialises a repo and populates its store with one intent, one
// committed attempt (with a scope violation, since the intent is in warn mode)
// and two evidence records: one fresh and independent, one stale.
func seededRepo(t *testing.T) (root string, attempt specv1.Attempt) {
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
		Repo: root, Title: "Fix auth", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope: specv1.Scope{Allow: []string{"src/**"}, Mode: specv1.ScopeModeWarn}, CreatedBy: "human:lakin",
	}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err = store.OpenAttempt(ctx, graph.OpenAttemptParams{Intent: intent.ID, Author: "agent:impl"}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{"src/a.go": "A", "docs/x.md": "X"} {
		if _, err = store.WriteFile(ctx, graph.WriteParams{Attempt: attempt.ID, Author: "agent:impl", Path: path, Content: []byte(content)}, keys.PrivateKey); err != nil {
			t.Fatal(err)
		}
	}
	res, err := store.CommitAttempt(ctx, graph.CommitParams{Attempt: attempt.ID, Author: "agent:impl", Model: "claude-opus-5", ModelVer: "1"}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	attempt = res.Attempt
	for _, world := range []specv1.WorldHash{attempt.World, graph.EmptyWorld()} {
		if _, err = store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
			Attempt: attempt.ID, Producer: "agent:ci", World: world, Kind: specv1.EvidenceKindTestRun,
			Outcome: specv1.EvidenceOutcomePass, Payload: []byte(`{"tests":1}`),
		}, keys.PrivateKey); err != nil {
			t.Fatal(err)
		}
	}
	return root, attempt
}

func TestAttemptListAndShow(t *testing.T) {
	root, attempt := seededRepo(t)

	list := execute(t, "attempt", "list", "--repo", root)
	if !strings.Contains(list, "agent:impl") || !strings.Contains(list, attempt.ID[:16]) {
		t.Fatalf("attempt list = %q", list)
	}

	show := execute(t, "attempt", "show", attempt.ID[:12], "--repo", root)
	for _, want := range []string{
		"agent:impl", "1 violation(s)", "docs/x.md", "claude-opus-5", "src/a.go",
		"independent, fresh", "STALE",
	} {
		if !strings.Contains(show, want) {
			t.Errorf("attempt show output missing %q:\n%s", want, show)
		}
	}

	asJSON := execute(t, "attempt", "show", attempt.ID, "--repo", root, "--format", "json")
	if !strings.Contains(asJSON, `"workspace_files"`) || !strings.Contains(asJSON, `"fresh": false`) {
		t.Fatalf("json output = %s", asJSON)
	}
}

func TestAttemptShowRejectsUnknownAndAmbiguousRefs(t *testing.T) {
	root, _ := seededRepo(t)
	for _, ref := range []string{"att_zzzz", "att_"} {
		command := New(nil)
		command.SetOut(&strings.Builder{})
		command.SetErr(&strings.Builder{})
		command.SetArgs([]string{"attempt", "show", ref, "--repo", root})
		if ref == "att_" {
			// Only one attempt exists, so the bare prefix is unique and valid.
			if err := command.Execute(); err != nil {
				t.Fatalf("unique prefix %q rejected: %v", ref, err)
			}
			continue
		}
		if err := command.Execute(); err == nil {
			t.Fatalf("unknown ref %q accepted", ref)
		}
	}
}

func TestEvidenceListShowsFreshnessAndIndependence(t *testing.T) {
	root, attempt := seededRepo(t)
	out := execute(t, "evidence", "list", "--repo", root, "--attempt", attempt.ID[:12])
	if strings.Count(out, "test-run") != 2 || !strings.Contains(out, "counted") || !strings.Contains(out, "stale") {
		t.Fatalf("evidence list = %q, want two records, one counted and one stale", out)
	}
}

func TestStatusSummarisesRepository(t *testing.T) {
	root, _ := seededRepo(t)
	out := execute(t, "status", "--repo", root)
	for _, want := range []string{"intents    1", "attempts   1", "evidence   2 (counted 1, stale 1, superseded 0, not independent 0)", "scope violations recorded on 1 attempt"} {
		if !strings.Contains(out, want) {
			t.Errorf("status output missing %q:\n%s", want, out)
		}
	}
}

func TestStatusWithoutStoreExplainsHowToProceed(t *testing.T) {
	command := New(nil)
	command.SetOut(&strings.Builder{})
	var errOut strings.Builder
	command.SetErr(&errOut)
	command.SetArgs([]string{"status", "--repo", t.TempDir()})
	err := command.Execute()
	if err == nil || !strings.Contains(err.Error(), "mei init") {
		t.Fatalf("error = %v, want guidance to run mei init", err)
	}
}

// addOpenAttempt opens another attempt on intent in the repo's store.
func addOpenAttempt(t *testing.T, root, intent string) error {
	t.Helper()
	backend, err := sqlite.Open(filepath.Join(root, ".meiosis", "meiosisd.db"))
	if err != nil {
		return err
	}
	defer func() { _ = backend.Close() }()
	keys, err := crypto.GenerateKeyPair()
	if err != nil {
		return err
	}
	_, err = graph.NewStore(backend).OpenAttempt(context.Background(), graph.OpenAttemptParams{Intent: intent, Author: "agent:other"}, keys.PrivateKey)
	return err
}

func TestAttemptShowEvidenceListAndStatusShowCarriedExpiredAndReasons(t *testing.T) {
	root := initRepo(t)
	execute(t, "init", "--repo", root, "--ide", "none")
	backend, err := sqlite.Open(filepath.Join(root, ".meiosis", "meiosisd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Close() }()

	keys, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	store := graph.NewStore(backend)
	ctx := context.Background()

	intent, err := store.CreateIntent(ctx, graph.CreateIntentParams{
		Repo:       root,
		Title:      "Standing engine CLI visibility",
		Goal:       "Verify all five evidence states in CLI",
		Acceptance: []specv1.Criterion{{Text: "All five evidence states rendered"}},
		Scope:      specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce},
		CreatedBy:  "human:owner",
	}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	att, err := store.OpenAttempt(ctx, graph.OpenAttemptParams{
		Intent: intent.ID,
		Author: "agent:coder",
	}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	if _, wErr := store.WriteFile(ctx, graph.WriteParams{
		Attempt: att.ID,
		Author:  "agent:coder",
		Path:    "pkg/a.go",
		Content: []byte("package a\n"),
	}, keys.PrivateKey); wErr != nil {
		t.Fatal(wErr)
	}
	if _, wErr := store.WriteFile(ctx, graph.WriteParams{
		Attempt: att.ID,
		Author:  "agent:coder",
		Path:    "pkg/b.go",
		Content: []byte("package b\n"),
	}, keys.PrivateKey); wErr != nil {
		t.Fatal(wErr)
	}
	res1, err := store.CommitAttempt(ctx, graph.CommitParams{
		Attempt: att.ID,
		Author:  "agent:coder",
	}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	w1 := res1.Attempt.World

	payload := json.RawMessage(`{"ok":true}`)
	exp := time.Now().UTC().Add(1200 * time.Millisecond)

	// 1. Carried: footprint pkg/a.go does not change in w2.
	if _, subErr := store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
		Attempt:   att.ID,
		World:     w1,
		Kind:      specv1.EvidenceKindTypeCheck,
		Producer:  "agent:ci",
		Outcome:   specv1.EvidenceOutcomePass,
		Footprint: []string{"pkg/a.go"},
		Payload:   payload,
	}, keys.PrivateKey); subErr != nil {
		t.Fatal(subErr)
	}

	// 2. Stale (path match): footprint includes pkg/b.go which changes in w2.
	if _, subErr := store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
		Attempt:   att.ID,
		World:     w1,
		Kind:      specv1.EvidenceKindStaticAnalysis,
		Producer:  "agent:ci",
		Outcome:   specv1.EvidenceOutcomePass,
		Footprint: []string{"pkg/a.go", "pkg/b.go"},
		Payload:   payload,
	}, keys.PrivateKey); subErr != nil {
		t.Fatal(subErr)
	}

	// 3. Stale (empty whole-world footprint).
	if _, subErr := store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
		Attempt:  att.ID,
		World:    w1,
		Kind:     specv1.EvidenceKindSecurityScan,
		Producer: "agent:ci",
		Outcome:  specv1.EvidenceOutcomePass,
		Payload:  payload,
	}, keys.PrivateKey); subErr != nil {
		t.Fatal(subErr)
	}

	// 4. Expired: short TTL, even though footprint pkg/a.go never changed.
	if _, subErr := store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
		Attempt:   att.ID,
		World:     w1,
		Kind:      specv1.EvidenceKindBenchmark,
		Producer:  "agent:ci",
		Outcome:   specv1.EvidenceOutcomePass,
		Footprint: []string{"pkg/a.go"},
		ExpiresAt: exp,
		Payload:   payload,
	}, keys.PrivateKey); subErr != nil {
		t.Fatal(subErr)
	}

	// 5. Superseded: replaced by a new test-run record on w2.
	oldEv, err := store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
		Attempt:   att.ID,
		World:     w1,
		Kind:      specv1.EvidenceKindTestRun,
		Producer:  "agent:ci",
		Outcome:   specv1.EvidenceOutcomePass,
		Footprint: []string{"pkg/a.go"},
		Payload:   payload,
	}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	// Modify only pkg/b.go and commit w2.
	if _, wErr := store.WriteFile(ctx, graph.WriteParams{
		Attempt: att.ID,
		Author:  "agent:coder",
		Path:    "pkg/b.go",
		Content: []byte("package b // modified\n"),
	}, keys.PrivateKey); wErr != nil {
		t.Fatal(wErr)
	}
	res2, err := store.CommitAttempt(ctx, graph.CommitParams{
		Attempt: att.ID,
		Author:  "agent:coder",
	}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	w2 := res2.Attempt.World

	// 6. Fresh: bound directly to w2 and supersedes oldEv.
	if _, subErr := store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
		Attempt:    att.ID,
		World:      w2,
		Kind:       specv1.EvidenceKindTestRun,
		Producer:   "agent:ci",
		Outcome:    specv1.EvidenceOutcomePass,
		Footprint:  []string{"pkg/**"},
		Supersedes: oldEv.ID,
		Payload:    payload,
	}, keys.PrivateKey); subErr != nil {
		t.Fatal(subErr)
	}

	// Wait until the short-lived benchmark evidence expires in real wall clock.
	if wait := time.Until(exp) + 100*time.Millisecond; wait > 0 {
		time.Sleep(wait)
	}

	showOut := execute(t, "attempt", "show", "--repo", root, att.ID[:12])
	for _, want := range []string{
		"independent, fresh",
		"CARRIED (world moved, dependencies unchanged; counted)",
		"STALE (not counted): pkg/b.go (modified)",
		"STALE (not counted): whole world changed (bound to a different world; no footprint)",
		"EXPIRED at ",
		"SUPERSEDED by ",
	} {
		if !strings.Contains(showOut, want) {
			t.Errorf("attempt show missing %q:\n%s", want, showOut)
		}
	}

	listOut := execute(t, "evidence", "list", "--repo", root, "--attempt", att.ID[:12])
	for _, want := range []string{
		"fresh (counted)",
		"carried (counted)",
		"stale (pkg/b.go (modified))",
		"stale (whole world changed)",
		"expired",
		"superseded",
	} {
		if !strings.Contains(listOut, want) {
			t.Errorf("evidence list missing %q:\n%s", want, listOut)
		}
	}

	statusOut := execute(t, "status", "--repo", root)
	wantStatus := "evidence   6 (counted 2, stale 2, superseded 1, not independent 0, carried 1, expired 1)"
	if !strings.Contains(statusOut, wantStatus) {
		t.Errorf("status output missing %q:\n%s", wantStatus, statusOut)
	}

	// Verify CLI JSON consistency between `evidence list` and `attempt show`,
	// plus `--standing` filtering on `evidence list`.
	listJSON := execute(t, "evidence", "list", "--repo", root, "--attempt", att.ID[:12], "--format", "json")
	var listViews []graph.EvidenceView
	if jErr := json.Unmarshal([]byte(listJSON), &listViews); jErr != nil {
		t.Fatalf("unmarshal evidence list json: %v\n%s", jErr, listJSON)
	}
	showJSON := execute(t, "attempt", "show", "--repo", root, att.ID[:12], "--format", "json")
	var report graph.AttemptReport
	if jErr := json.Unmarshal([]byte(showJSON), &report); jErr != nil {
		t.Fatalf("unmarshal attempt show json: %v\n%s", jErr, showJSON)
	}
	if len(listViews) != len(report.Evidence) || len(listViews) != 6 {
		t.Fatalf("len mismatch: list=%d show=%d, want 6", len(listViews), len(report.Evidence))
	}
	for i := range listViews {
		if listViews[i].Standing != string(report.Evidence[i].Standing) ||
			listViews[i].Counted != report.Evidence[i].Counted ||
			listViews[i].Fresh != report.Evidence[i].Fresh ||
			listViews[i].Carried != report.Evidence[i].Carried {
			t.Errorf("entry %d mismatch between evidence list (%+v) and attempt show (%+v)", i, listViews[i], report.Evidence[i])
		}
	}
	for filter, want := range map[string]int{
		"counted":    2,
		"fresh":      1,
		"carried":    1,
		"stale":      2,
		"expired":    1,
		"superseded": 1,
	} {
		raw := execute(t, "evidence", "list", "--repo", root, "--attempt", att.ID[:12], "--standing", filter, "--format", "json")
		var filtered []graph.EvidenceView
		if jErr := json.Unmarshal([]byte(raw), &filtered); jErr != nil {
			t.Fatalf("unmarshal filtered %s json: %v", filter, jErr)
		}
		if len(filtered) != want {
			t.Errorf("evidence list --standing %s returned %d records, want %d", filter, len(filtered), want)
		}
	}

	cmd := New(nil)
	cmd.SetArgs([]string{"evidence", "list", "--repo", root, "--standing", "invalid-state"})
	if execErr := cmd.Execute(); execErr == nil {
		t.Error("evidence list --standing invalid-state succeeded")
	}
}
