package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mindfire-test/meiosis/internal/graph"
	"github.com/mindfire-test/meiosis/pkg/crypto"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/storage/sqlite"
	"github.com/mindfire-test/meiosis/pkg/worlds"
)

// deliveredRepo seeds a store with a change delivered to main, independent
// evidence with a footprint on src/a.go, an unrelated push, and then a push by
// human:mallory that changes src/a.go.
func deliveredRepo(t *testing.T) (root string, attempt specv1.Attempt, culprit specv1.RefUpdate) {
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
		Repo: "web", Title: "Fix auth", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope: specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce}, CreatedBy: "human:lakin",
	}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err = store.OpenAttempt(ctx, graph.OpenAttemptParams{Intent: intent.ID, Author: "agent:impl"}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"src/a.go": "package a\n", "src/b.go": "package b\n"}
	for path, content := range files {
		if _, err = store.WriteFile(ctx, graph.WriteParams{Attempt: attempt.ID, Author: "agent:impl", Path: path, Content: []byte(content)}, keys.PrivateKey); err != nil {
			t.Fatal(err)
		}
	}
	res, err := store.CommitAttempt(ctx, graph.CommitParams{Attempt: attempt.ID, Author: "agent:impl", Model: "m", ModelVer: "1"}, keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	attempt = res.Attempt

	var tip *specv1.RefUpdate
	pushes := 0
	push := func(tree map[string]string, pusher string) specv1.RefUpdate {
		blobs, manifest := map[string][]byte{}, worlds.Manifest{}
		for p, c := range tree {
			blobs[p], manifest[p] = []byte(c), graph.PinDigest([]byte(c))
		}
		mem, memErr := worlds.NewMemoryTree(blobs)
		if memErr != nil {
			t.Fatal(memErr)
		}
		world, worldErr := worlds.New(ctx, mem)
		if worldErr != nil {
			t.Fatal(worldErr)
		}
		params := graph.RefUpdateParams{
			Repo: "web", Ref: "refs/heads/main", NewCommit: strings.Repeat(fmt.Sprintf("%x", pushes+10), 40),
			World: world.Hash(), Manifest: manifest, PushedBy: pusher, Intent: intent.ID, SignedBy: "human:server",
		}
		if tip != nil {
			base := tip.World
			params.OldCommit, params.BaseWorld = tip.NewCommit, &base
		}
		rec, recErr := store.RecordRefUpdate(ctx, params, keys.PrivateKey)
		if recErr != nil {
			t.Fatal(recErr)
		}
		tip = &rec
		pushes++
		return rec
	}

	push(files, "human:dev")
	if _, err = store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
		Attempt: attempt.ID, Producer: "agent:ci", World: attempt.World, Kind: specv1.EvidenceKindTestRun,
		Outcome: specv1.EvidenceOutcomePass, Payload: []byte(`{"tests":1}`), Footprint: []string{"src/a.go"},
	}, keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
	files["docs/notes.md"] = "unrelated\n"
	push(files, "human:other")
	files["src/a.go"] = "package a // changed\n"
	culprit = push(files, "human:mallory")
	return root, attempt, culprit
}

func TestStandingNamesTheInvalidatingCommitAndPath(t *testing.T) {
	root, attempt, culprit := deliveredRepo(t)

	show := execute(t, "standing", attempt.ID[:12], "--repo", root)
	for _, want := range []string{"STALE", "test-run", culprit.NewCommit[:12], "human:mallory", "src/a.go modified"} {
		if !strings.Contains(show, want) {
			t.Fatalf("standing %s = %q, want %q", attempt.ID[:12], show, want)
		}
	}

	report := execute(t, "standing", "--repo", root)
	for _, want := range []string{"web refs/heads/main", "STALE", "human:mallory", "src/a.go modified", "stale dependents", "stale intents: " + attempt.Intent} {
		if !strings.Contains(report, want) {
			t.Fatalf("standing = %q, want %q", report, want)
		}
	}

	var got graph.ChangeStanding
	if err := json.Unmarshal([]byte(execute(t, "standing", attempt.ID, "--repo", root, "--format", "json")), &got); err != nil {
		t.Fatal(err)
	}
	if got.State != graph.ChangeStale || got.Invalidation == nil || got.Invalidation.Commit != culprit.NewCommit || got.Invalidation.Path != "src/a.go" {
		t.Fatalf("json standing = %+v", got)
	}
}

func TestStandingNeedsRecordedPushes(t *testing.T) {
	root := initRepo(t)
	execute(t, "init", "--repo", root, "--ide", "none")
	backend, err := sqlite.Open(filepath.Join(root, ".meiosis", "meiosisd.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = backend.Close()
	if _, err := run("", "standing", "--repo", root); err == nil || !strings.Contains(err.Error(), "no pushes to refs/heads/main") {
		t.Fatalf("err = %v, want a hint that nothing was pushed", err)
	}
}
