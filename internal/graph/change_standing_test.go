package graph_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/mindfire-test/meiosis/internal/graph"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/worlds"
)

const mainRef = "refs/heads/main"

// delivery is one attempt on a repository whose main ref moves push by push.
type delivery struct {
	env     *attemptEnv
	intent  specv1.Intent
	attempt specv1.Attempt
	pushes  int
	tipOf   *specv1.RefUpdate
}

// newDelivery commits an attempt that writes files, under an intent that pins pins.
func newDelivery(t testing.TB, files map[string]string, pins []specv1.ContextPin) *delivery {
	t.Helper()
	env := newAttemptEnv(t)
	ctx := context.Background()
	intent, err := env.store.CreateIntent(ctx, graph.CreateIntentParams{
		Repo: "r", Title: "t", Goal: "g", Acceptance: []specv1.Criterion{{Text: "ok"}},
		Scope: specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce}, ContextPins: pins, CreatedBy: "human:lakin",
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := env.store.OpenAttempt(ctx, graph.OpenAttemptParams{Intent: intent.ID, Author: "agent:impl"}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for path, content := range files {
		if _, err = env.write(attempt, path, content); err != nil {
			t.Fatal(err)
		}
	}
	res, err := env.store.CommitAttempt(ctx, graph.CommitParams{
		Attempt: attempt.ID, Author: "agent:impl", Model: "m", ModelVer: "1", Tools: []string{"t"},
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return &delivery{env: env, intent: intent, attempt: res.Attempt}
}

// push records a push to main whose tree is exactly files, by pusher.
func (d *delivery) push(t testing.TB, files map[string]string, pusher string) specv1.RefUpdate {
	t.Helper()
	ctx := context.Background()
	tree := map[string][]byte{}
	manifest := worlds.Manifest{}
	for path, content := range files {
		tree[path] = []byte(content)
		manifest[path] = graph.PinDigest([]byte(content))
	}
	mem, err := worlds.NewMemoryTree(tree)
	if err != nil {
		t.Fatal(err)
	}
	world, err := worlds.New(ctx, mem)
	if err != nil {
		t.Fatal(err)
	}
	d.pushes++
	params := graph.RefUpdateParams{
		Repo: "r", Ref: mainRef, NewCommit: fmt.Sprintf("%040x", d.pushes),
		World: world.Hash(), Manifest: manifest, PushedBy: pusher, Intent: d.intent.ID, SignedBy: "human:server",
	}
	if d.tipOf != nil {
		base := d.tipOf.World
		params.OldCommit, params.BaseWorld = d.tipOf.NewCommit, &base
	}
	rec, err := d.env.store.RecordRefUpdate(ctx, params, d.env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	d.tipOf = &rec
	return rec
}

// evidence submits an independent passing test run for world with footprint.
func (d *delivery) evidence(t testing.TB, world specv1.WorldHash, footprint []string, mutate func(*graph.SubmitEvidenceParams)) specv1.Evidence {
	t.Helper()
	p := graph.SubmitEvidenceParams{
		Attempt: d.attempt.ID, Producer: "agent:ci", World: world,
		Kind: specv1.EvidenceKindTestRun, Outcome: specv1.EvidenceOutcomePass,
		Payload: json.RawMessage(`{"passed":1}`), Footprint: footprint,
	}
	if mutate != nil {
		mutate(&p)
	}
	e, err := d.env.store.SubmitEvidence(context.Background(), p, d.env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (d *delivery) standing(t *testing.T, now time.Time) graph.ChangeStanding {
	t.Helper()
	got, err := d.env.store.ChangeStanding(context.Background(), graph.ChangeStandingParams{
		Attempt: d.attempt.ID, Repo: "r", Ref: mainRef, Requirements: graph.DefaultRequirements(), Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

var baseFiles = map[string]string{"src/a.go": "package a\n", "src/b.go": "package b\n"}

func with(files map[string]string, path, content string) map[string]string {
	out := map[string]string{}
	for k, v := range files {
		out[k] = v
	}
	out[path] = content
	return out
}

func TestChangeStandingIsVerifiedWhileItsEvidenceHolds(t *testing.T) {
	d := newDelivery(t, baseFiles, nil)
	landed := d.push(t, baseFiles, "human:dev")
	if landed.World != d.attempt.World {
		t.Fatalf("the pushed tree must be the attempt's world: %s vs %s", landed.World.Short(), d.attempt.World.Short())
	}
	d.evidence(t, d.attempt.World, []string{"src/a.go"}, nil)

	got := d.standing(t, time.Time{})
	if got.State != graph.ChangeVerified || got.Invalidation != nil || len(got.Unmet) != 0 {
		t.Fatalf("standing = %+v, want verified", got)
	}
	if got.Landed == nil || got.Landed.Commit != landed.NewCommit || got.Head != landed.World {
		t.Fatalf("landed = %+v head = %s", got.Landed, got.Head.Short())
	}
}

func TestAnUnrelatedPushKeepsTheChangeVerified(t *testing.T) {
	d := newDelivery(t, baseFiles, nil)
	d.push(t, baseFiles, "human:dev")
	d.evidence(t, d.attempt.World, []string{"src/a.go"}, nil)

	d.push(t, with(baseFiles, "docs/notes.md", "unrelated\n"), "human:other")

	got := d.standing(t, time.Time{})
	if got.State != graph.ChangeVerified {
		t.Fatalf("standing = %+v, want verified: the evidence is carried", got)
	}
}

func TestAPushToAFootprintPathMakesTheChangeStaleAndNamesIt(t *testing.T) {
	d := newDelivery(t, baseFiles, nil)
	d.push(t, baseFiles, "human:dev")
	ev := d.evidence(t, d.attempt.World, []string{"src/a.go"}, nil)

	d.push(t, with(baseFiles, "docs/notes.md", "unrelated\n"), "human:other")
	culprit := d.push(t, with(with(baseFiles, "docs/notes.md", "unrelated\n"), "src/a.go", "package a // changed\n"), "human:mallory")
	d.push(t, with(with(baseFiles, "docs/notes.md", "again\n"), "src/a.go", "package a // changed again\n"), "human:later")

	got := d.standing(t, time.Time{})
	if got.State != graph.ChangeStale || len(got.Unmet) != 1 || got.Unmet[0] != specv1.EvidenceKindTestRun {
		t.Fatalf("standing = %+v, want stale with the test run unmet", got)
	}
	inv := got.Invalidation
	if inv == nil {
		t.Fatal("a stale change must name the push that broke it")
	}
	if inv.Cause != graph.CauseEvidence || inv.Path != "src/a.go" || inv.Change != graph.ChangeModified || inv.Evidence != ev.ID {
		t.Fatalf("invalidation = %+v", inv)
	}
	if inv.Commit != culprit.NewCommit || inv.PushedBy != "human:mallory" || inv.RefUpdate != culprit.ID || !inv.At.Equal(culprit.At) {
		t.Fatalf("invalidation names %s by %s, want the first breaking push %s by human:mallory", inv.Commit, inv.PushedBy, culprit.NewCommit)
	}
}

func TestEvidenceWithNoFootprintGoesStaleOnAnyPush(t *testing.T) {
	d := newDelivery(t, baseFiles, nil)
	d.push(t, baseFiles, "human:dev")
	d.evidence(t, d.attempt.World, nil, nil)
	culprit := d.push(t, with(baseFiles, "docs/notes.md", "anything\n"), "human:other")

	got := d.standing(t, time.Time{})
	if got.State != graph.ChangeStale || got.Invalidation == nil || got.Invalidation.Change != graph.ReasonWorldChanged || got.Invalidation.Path != "" || got.Invalidation.Commit != culprit.NewCommit {
		t.Fatalf("standing = %+v, want stale because the whole world is a dependency", got)
	}
}

func TestAChangeWithoutIndependentEvidenceIsUnverified(t *testing.T) {
	d := newDelivery(t, baseFiles, nil)
	d.push(t, baseFiles, "human:dev")

	if got := d.standing(t, time.Time{}); got.State != graph.ChangeUnverified || len(got.Unmet) != 1 {
		t.Fatalf("no evidence: standing = %+v, want unverified", got)
	}

	d.evidence(t, d.attempt.World, []string{"src/a.go"}, func(p *graph.SubmitEvidenceParams) { p.Producer = "agent:impl" })
	if got := d.standing(t, time.Time{}); got.State != graph.ChangeUnverified {
		t.Fatalf("author-produced evidence: standing = %+v, want unverified", got)
	}

	d.evidence(t, d.attempt.World, []string{"src/a.go"}, func(p *graph.SubmitEvidenceParams) { p.Outcome = specv1.EvidenceOutcomeFail })
	if got := d.standing(t, time.Time{}); got.State != graph.ChangeUnverified {
		t.Fatalf("failing evidence: standing = %+v, want unverified", got)
	}
}

func TestAChangeThatNeverReachedTheRefIsUnverified(t *testing.T) {
	d := newDelivery(t, baseFiles, nil)
	d.evidence(t, d.attempt.World, []string{"src/a.go"}, nil)
	d.push(t, map[string]string{"other.txt": "a different tree\n"}, "human:dev")

	got := d.standing(t, time.Time{})
	if got.State != graph.ChangeUnverified || got.Landed != nil {
		t.Fatalf("standing = %+v, want unverified and not landed", got)
	}
}

func TestEvidenceThatExpiresLeavesTheChangeStaleWithNoCommitToBlame(t *testing.T) {
	d := newDelivery(t, baseFiles, nil)
	d.push(t, baseFiles, "human:dev")
	expires := time.Now().Add(time.Hour)
	d.evidence(t, d.attempt.World, []string{"src/a.go"}, func(p *graph.SubmitEvidenceParams) { p.ExpiresAt = expires })

	if got := d.standing(t, time.Now()); got.State != graph.ChangeVerified {
		t.Fatalf("before expiry: standing = %+v", got)
	}
	got := d.standing(t, expires.Add(time.Minute))
	if got.State != graph.ChangeStale || got.Invalidation != nil {
		t.Fatalf("after expiry: standing = %+v, want stale with no invalidating push", got)
	}
}

func TestFreshEvidenceForTheNewTipMakesAStaleChangeVerifiedAgain(t *testing.T) {
	d := newDelivery(t, baseFiles, nil)
	d.push(t, baseFiles, "human:dev")
	d.evidence(t, d.attempt.World, []string{"src/a.go"}, nil)
	changed := with(baseFiles, "src/a.go", "package a // changed\n")
	tip := d.push(t, changed, "human:other")
	if got := d.standing(t, time.Time{}); got.State != graph.ChangeStale {
		t.Fatalf("standing = %+v, want stale", got)
	}

	d.evidence(t, tip.World, []string{"src/a.go"}, nil)
	if got := d.standing(t, time.Time{}); got.State != graph.ChangeVerified {
		t.Fatalf("after re-testing the tip: standing = %+v, want verified", got)
	}
}

func TestAChangedPinnedDocumentMakesTheChangeStaleAndNamesThePush(t *testing.T) {
	spec := "# Spec\nv1\n"
	pin, err := graph.NewContextPin("docs/spec.md", specv1.ContextPinKindSpec, []byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	files := with(baseFiles, "docs/spec.md", spec)
	d := newDelivery(t, files, []specv1.ContextPin{pin})
	d.push(t, files, "human:dev")
	d.evidence(t, d.attempt.World, []string{"src/a.go"}, nil)

	d.push(t, with(files, "docs/other.md", "x\n"), "human:other")
	if got := d.standing(t, time.Time{}); got.State != graph.ChangeVerified || got.Pins[0].Status != graph.PinMatch {
		t.Fatalf("an unrelated push: standing = %+v", got)
	}

	culprit := d.push(t, with(with(files, "docs/other.md", "x\n"), "docs/spec.md", "# Spec\nv2\n"), "human:author")
	got := d.standing(t, time.Time{})
	if got.State != graph.ChangeStale || len(got.Unmet) != 0 || got.Invalidation != nil {
		t.Fatalf("standing = %+v, want stale from the pin alone, with its evidence intact", got)
	}
	by := got.Pins[0].InvalidatedBy
	if got.Pins[0].Status != graph.PinChanged || by == nil || by.Cause != graph.CauseContextPin ||
		by.Path != "docs/spec.md" || by.Commit != culprit.NewCommit || by.PushedBy != "human:author" || by.Change != graph.ChangeModified {
		t.Fatalf("pin = %+v, invalidated by %+v", got.Pins[0], by)
	}
}

func TestADeletedPinnedDocumentIsMissingAndStale(t *testing.T) {
	pin, err := graph.NewContextPin("docs/spec.md", specv1.ContextPinKindSpec, []byte("spec\n"))
	if err != nil {
		t.Fatal(err)
	}
	files := with(baseFiles, "docs/spec.md", "spec\n")
	d := newDelivery(t, files, []specv1.ContextPin{pin})
	d.push(t, files, "human:dev")
	d.evidence(t, d.attempt.World, []string{"src/a.go"}, nil)
	d.push(t, baseFiles, "human:other")

	got := d.standing(t, time.Time{})
	if got.State != graph.ChangeStale || got.Pins[0].Status != graph.PinMissing || got.Pins[0].InvalidatedBy == nil || got.Pins[0].InvalidatedBy.Change != graph.ChangeDeleted {
		t.Fatalf("standing = %+v", got)
	}
}

func TestPinsThatAreNotRepositoryPathsAreNotJudged(t *testing.T) {
	pin, err := graph.NewContextPin("https://example.com/adr-7", specv1.ContextPinKindADR, []byte("adr\n"))
	if err != nil {
		t.Fatal(err)
	}
	d := newDelivery(t, baseFiles, []specv1.ContextPin{pin})
	d.push(t, baseFiles, "human:dev")
	d.evidence(t, d.attempt.World, []string{"src/a.go"}, nil)

	got := d.standing(t, time.Time{})
	if got.State != graph.ChangeVerified || got.Pins[0].Status != graph.PinUnchecked {
		t.Fatalf("standing = %+v, want verified with the pin unchecked", got)
	}
}

func TestChangeStandingRejectsMissingInputs(t *testing.T) {
	env := newAttemptEnv(t)
	for _, p := range []graph.ChangeStandingParams{{}, {Attempt: "att_x", Repo: "r"}, {Attempt: "att_x", Ref: mainRef}} {
		if _, err := env.store.ChangeStanding(context.Background(), p); !errors.Is(err, graph.ErrInvalidParams) {
			t.Fatalf("ChangeStanding(%+v) error = %v, want ErrInvalidParams", p, err)
		}
	}
}
