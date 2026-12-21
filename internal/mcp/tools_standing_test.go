package mcp

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/mindfire-test/meiosis/internal/graph"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/worlds"
)

// seeded is a change delivered to main: an intent, a committed attempt with
// independent evidence footprinted on src/a.go, and the pushes that followed.
type seeded struct {
	intent  specv1.Intent
	attempt specv1.Attempt
	culprit specv1.RefUpdate
}

// seedDelivered writes files to a new attempt, pushes them to main, records
// evidence, then pushes an unrelated change and, if breakIt, a change to
// src/a.go by human:mallory.
func seedDelivered(t *testing.T, s *Server, title string, files map[string]string, breakIt bool) seeded {
	t.Helper()
	ctx := context.Background()
	intent, err := s.Graph.CreateIntent(ctx, graph.CreateIntentParams{
		Repo: "web", Title: title, Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope: specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce}, CreatedBy: "human:lakin",
	}, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := s.Graph.OpenAttempt(ctx, graph.OpenAttemptParams{Intent: intent.ID, Author: s.Principal}, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	for path, content := range files {
		if _, err = s.Graph.WriteFile(ctx, graph.WriteParams{Attempt: attempt.ID, Author: s.Principal, Path: path, Content: []byte(content)}, s.Key); err != nil {
			t.Fatal(err)
		}
	}
	res, err := s.Graph.CommitAttempt(ctx, graph.CommitParams{
		Attempt: attempt.ID, Author: s.Principal, Model: "claude-opus-5", ModelVer: "1", Tools: []string{"edit"}, Prompt: "fix the bug",
	}, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	out := seeded{intent: intent, attempt: res.Attempt}

	tree := map[string]string{}
	for k, v := range files {
		tree[k] = v
	}
	pushTree(t, s, intent.ID, tree, "human:dev")
	if _, err = s.Graph.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
		Attempt: out.attempt.ID, Producer: "agent:ci", World: out.attempt.World, Kind: specv1.EvidenceKindTestRun,
		Outcome: specv1.EvidenceOutcomePass, Payload: []byte(`{"passed":3}`), Footprint: []string{"src/a.go"},
	}, s.Key); err != nil {
		t.Fatal(err)
	}
	tree["docs/notes.md"] = "unrelated\n"
	out.culprit = pushTree(t, s, intent.ID, tree, "human:other")
	if breakIt {
		tree["src/a.go"] = "package a // changed\n"
		out.culprit = pushTree(t, s, intent.ID, tree, "human:mallory")
	}
	return out
}

// pushTree records a push to web's main whose tree is exactly files.
func pushTree(t *testing.T, s *Server, intent string, files map[string]string, pusher string) specv1.RefUpdate {
	t.Helper()
	ctx := context.Background()
	blobs, manifest := map[string][]byte{}, worlds.Manifest{}
	for p, c := range files {
		blobs[p], manifest[p] = []byte(c), graph.PinDigest([]byte(c))
	}
	mem, err := worlds.NewMemoryTree(blobs)
	if err != nil {
		t.Fatal(err)
	}
	world, err := worlds.New(ctx, mem)
	if err != nil {
		t.Fatal(err)
	}
	prior, err := s.Graph.ListRefUpdates(ctx, "web", "refs/heads/main")
	if err != nil {
		t.Fatal(err)
	}
	params := graph.RefUpdateParams{
		Repo: "web", Ref: "refs/heads/main", NewCommit: strings.Repeat(fmt.Sprintf("%x", len(prior)+10), 40),
		World: world.Hash(), Manifest: manifest, PushedBy: pusher, Intent: intent, SignedBy: "human:server",
	}
	if n := len(prior); n > 0 {
		base := prior[n-1].World
		params.OldCommit, params.BaseWorld = prior[n-1].NewCommit, &base
	}
	rec, err := s.Graph.RecordRefUpdate(ctx, params, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestChangeStandingThroughTheAPINamesTheInvalidatingPush(t *testing.T) {
	s, issuer := enforcingServer(t)
	d := seedDelivered(t, s, "Fix auth", map[string]string{"src/a.go": "package a\n"}, true)
	a := newAPI(t, s)
	bearer := map[string]string{"Authorization": "Bearer " + bearerOf(t, issueToken(t, issuer, s.Principal, specv1.CapabilityTokenAnyIntent))}

	status, out := a.post("change_standing", map[string]any{"attempt": d.attempt.ID}, bearer)
	if status != 200 {
		t.Fatalf("status %d: %v", status, out)
	}
	res := out["result"].(map[string]any)
	inv, _ := res["invalidation"].(map[string]any)
	if res["state"] != "stale" || inv == nil || inv["commit"] != d.culprit.NewCommit || inv["pushed_by"] != "human:mallory" || inv["path"] != "src/a.go" {
		t.Fatalf("standing = %v", res)
	}

	status, out = a.post("change_standing", map[string]any{}, bearer)
	if status != 200 {
		t.Fatalf("status %d: %v", status, out)
	}
	report := out["result"].(map[string]any)
	if report["repo"] != "web" || len(report["stale"].([]any)) != 1 || report["stale_intents"].([]any)[0] != d.intent.ID {
		t.Fatalf("report = %v", report)
	}
}

func TestChangeStandingShowsABoundTokenOnlyItsIntent(t *testing.T) {
	s, issuer := enforcingServer(t)
	mine := seedDelivered(t, s, "Mine", map[string]string{"src/a.go": "package a\n"}, false)
	other := seedDelivered(t, s, "Other", map[string]string{"src/a.go": "package a\n", "src/b.go": "package b\n"}, true)

	bound := tokenArg(t, issueToken(t, issuer, s.Principal, mine.intent.ID))
	out, errText := call(t, s, "change_standing", map[string]any{"capability_token": bound})
	if errText != "" {
		t.Fatal(errText)
	}
	for _, c := range out["changes"].([]any) {
		if c.(map[string]any)["intent"] != mine.intent.ID {
			t.Fatalf("a bound token sees another intent's change: %v", c)
		}
	}
	if _, errText = call(t, s, "change_standing", map[string]any{"attempt": other.attempt.ID, "capability_token": bound}); !strings.Contains(errText, "different intent") {
		t.Fatalf("bound token asking about another intent's attempt = %q", errText)
	}
}

func TestChangeStandingErrorsSayWhatIsMissing(t *testing.T) {
	s, issuer := enforcingServer(t)
	a := newAPI(t, s)
	bearer := map[string]string{"Authorization": "Bearer " + bearerOf(t, issueToken(t, issuer, s.Principal, specv1.CapabilityTokenAnyIntent))}
	if status, out := a.post("change_standing", map[string]any{}, bearer); status != 404 || errCode(out) != "not_found" {
		t.Fatalf("no pushes: %d %v", status, out)
	}
	if status, out := a.post("change_standing", map[string]any{}, nil); status != 401 {
		t.Fatalf("no token: %d %v", status, out)
	}
}
