package graph_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/mindfire-test/meiosis/internal/graph"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/worlds"
)

func TestEvaluateStanding(t *testing.T) {
	w1, w2 := specv1.WorldHash{1}, specv1.WorldHash{2}
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	modified := func(path string) graph.FileChange {
		return graph.FileChange{Path: path, Status: graph.ChangeModified}
	}
	evidence := func(world specv1.WorldHash, footprint ...string) specv1.Evidence {
		return specv1.Evidence{World: world, Footprint: footprint}
	}
	expiring := func(at time.Time, footprint ...string) specv1.Evidence {
		e := evidence(w1, footprint...)
		e.ExpiresAt = at
		return e
	}

	tests := []struct {
		name    string
		in      graph.StandingInput
		want    graph.Standing
		reasons []graph.StandingReason
	}{
		{
			name: "same world is fresh",
			in:   graph.StandingInput{Evidence: evidence(w1, "internal/auth/**"), Current: w1, Now: now},
			want: graph.StandingFresh,
		},
		{
			name: "same world with empty footprint is fresh",
			in:   graph.StandingInput{Evidence: evidence(w1), Current: w1, Now: now},
			want: graph.StandingFresh,
		},
		{
			name: "same world ignores changes",
			in:   graph.StandingInput{Evidence: evidence(w1, "a.go"), Current: w1, Changes: []graph.FileChange{modified("a.go")}, Now: now},
			want: graph.StandingFresh,
		},
		{
			name: "moved world, unrelated change, is carried",
			in: graph.StandingInput{
				Evidence: evidence(w1, "internal/auth/**"), Current: w2,
				Changes: []graph.FileChange{modified("README.md")}, Now: now,
			},
			want: graph.StandingCarried,
		},
		{
			name: "moved world, no changed paths, is carried",
			in:   graph.StandingInput{Evidence: evidence(w1, "a.go"), Current: w2, Now: now},
			want: graph.StandingCarried,
		},
		{
			name: "glob matches a changed path",
			in: graph.StandingInput{
				Evidence: evidence(w1, "internal/auth/**"), Current: w2,
				Changes: []graph.FileChange{modified("internal/auth/token.go"), modified("README.md")}, Now: now,
			},
			want:    graph.StandingStale,
			reasons: []graph.StandingReason{{Path: "internal/auth/token.go", Change: graph.ChangeModified}},
		},
		{
			name: "exact path matches a changed path",
			in: graph.StandingInput{
				Evidence: evidence(w1, "pkg/crypto/sign.go"), Current: w2,
				Changes: []graph.FileChange{modified("pkg/crypto/sign.go")}, Now: now,
			},
			want:    graph.StandingStale,
			reasons: []graph.StandingReason{{Path: "pkg/crypto/sign.go", Change: graph.ChangeModified}},
		},
		{
			name: "exact path does not match a sibling",
			in: graph.StandingInput{
				Evidence: evidence(w1, "pkg/crypto/sign.go"), Current: w2,
				Changes: []graph.FileChange{modified("pkg/crypto/sign_test.go")}, Now: now,
			},
			want: graph.StandingCarried,
		},
		{
			name: "added and deleted files count",
			in: graph.StandingInput{
				Evidence: evidence(w1, "internal/auth/**"), Current: w2,
				Changes: []graph.FileChange{
					{Path: "internal/auth/old.go", Status: graph.ChangeDeleted},
					{Path: "internal/auth/new.go", Status: graph.ChangeAdded},
				},
				Now: now,
			},
			want: graph.StandingStale,
			reasons: []graph.StandingReason{
				{Path: "internal/auth/new.go", Change: graph.ChangeAdded},
				{Path: "internal/auth/old.go", Change: graph.ChangeDeleted},
			},
		},
		{
			name: "reasons sorted by path",
			in: graph.StandingInput{
				Evidence: evidence(w1, "**"), Current: w2,
				Changes: []graph.FileChange{modified("z.go"), modified("a.go"), modified("m.go")}, Now: now,
			},
			want: graph.StandingStale,
			reasons: []graph.StandingReason{
				{Path: "a.go", Change: graph.ChangeModified},
				{Path: "m.go", Change: graph.ChangeModified},
				{Path: "z.go", Change: graph.ChangeModified},
			},
		},
		{
			name:    "empty footprint is the whole world: stale once the world moves",
			in:      graph.StandingInput{Evidence: evidence(w1), Current: w2, Now: now},
			want:    graph.StandingStale,
			reasons: []graph.StandingReason{{Change: graph.ReasonWorldChanged}},
		},
		{
			name: "invalid stored pattern counts as a match",
			in: graph.StandingInput{
				Evidence: evidence(w1, "internal/[bad"), Current: w2,
				Changes: []graph.FileChange{modified("README.md")}, Now: now,
			},
			want:    graph.StandingStale,
			reasons: []graph.StandingReason{{Path: "README.md", Change: graph.ChangeModified}},
		},
		{
			name: "past expires_at is expired, even in the same world",
			in:   graph.StandingInput{Evidence: expiring(now.Add(-time.Second), "a.go"), Current: w1, Now: now},
			want: graph.StandingExpired,
		},
		{
			name: "exactly at expires_at is not yet expired",
			in:   graph.StandingInput{Evidence: expiring(now, "a.go"), Current: w1, Now: now},
			want: graph.StandingFresh,
		},
		{
			name: "expiry beats stale",
			in: graph.StandingInput{
				Evidence: expiring(now.Add(-time.Hour), "a.go"), Current: w2,
				Changes: []graph.FileChange{modified("a.go")}, Now: now,
			},
			want: graph.StandingExpired,
		},
		{
			name: "superseded beats everything",
			in: graph.StandingInput{
				Evidence: expiring(now.Add(-time.Hour), "a.go"), SupersededBy: "evd_next", Current: w1, Now: now,
			},
			want: graph.StandingSuperseded,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reasons := graph.EvaluateStanding(tt.in)
			if got != tt.want {
				t.Fatalf("standing = %q, want %q", got, tt.want)
			}
			if !reflect.DeepEqual(reasons, tt.reasons) {
				t.Fatalf("reasons = %+v, want %+v", reasons, tt.reasons)
			}
			if got == graph.StandingStale && len(reasons) == 0 {
				t.Fatal("stale without a reason")
			}
		})
	}
}

func TestEvaluateStandingDoesNotModifyChanges(t *testing.T) {
	changes := []graph.FileChange{
		{Path: "b.go", Status: graph.ChangeModified},
		{Path: "a.go", Status: graph.ChangeModified},
	}
	graph.EvaluateStanding(graph.StandingInput{
		Evidence: specv1.Evidence{World: specv1.WorldHash{1}, Footprint: []string{"**"}},
		Current:  specv1.WorldHash{2},
		Changes:  changes,
		Now:      time.Now(),
	})
	if changes[0].Path != "b.go" || changes[1].Path != "a.go" {
		t.Fatalf("changes reordered to %+v", changes)
	}
}

func TestStandingCounts(t *testing.T) {
	want := map[graph.Standing]bool{
		graph.StandingFresh:      true,
		graph.StandingCarried:    true,
		graph.StandingStale:      false,
		graph.StandingExpired:    false,
		graph.StandingSuperseded: false,
	}
	for s, counts := range want {
		if s.Counts() != counts {
			t.Errorf("%s.Counts() = %t, want %t", s, s.Counts(), counts)
		}
	}
}

func TestEvaluateStandingWithChangeSet(t *testing.T) {
	w1, w2 := specv1.WorldHash{1}, specv1.WorldHash{2}
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name    string
		in      graph.StandingInput
		want    graph.Standing
		reasons []graph.StandingReason
	}{
		{
			name: "ChangeSet unrelated change is carried",
			in: graph.StandingInput{
				Evidence: specv1.Evidence{World: w1, Footprint: []string{"internal/auth/**"}},
				Current:  w2,
				ChangeSet: worlds.ChangeSet{Changes: []worlds.ManifestChange{
					{Path: "docs/readme.md", Kind: worlds.Modified, Before: "aaa", After: "bbb"},
				}},
				Now: now,
			},
			want: graph.StandingCarried,
		},
		{
			name: "ChangeSet matching added, modified, deleted is stale with sorted reasons",
			in: graph.StandingInput{
				Evidence: specv1.Evidence{World: w1, Footprint: []string{"internal/auth/**", "pkg/a.go"}},
				Current:  w2,
				ChangeSet: worlds.ChangeSet{Changes: []worlds.ManifestChange{
					{Path: "pkg/a.go", Kind: worlds.Deleted, Before: "aaa"},
					{Path: "internal/auth/token.go", Kind: worlds.Modified, Before: "aaa", After: "bbb"},
					{Path: "internal/auth/new.go", Kind: worlds.Added, After: "ccc"},
					{Path: "docs/readme.md", Kind: worlds.Modified, Before: "111", After: "222"},
				}},
				Now: now,
			},
			want: graph.StandingStale,
			reasons: []graph.StandingReason{
				{Path: "internal/auth/new.go", Change: graph.ChangeAdded},
				{Path: "internal/auth/token.go", Change: graph.ChangeModified},
				{Path: "pkg/a.go", Change: graph.ChangeDeleted},
			},
		},
		{
			name: "ChangeSet no-op modified digest is ignored",
			in: graph.StandingInput{
				Evidence: specv1.Evidence{World: w1, Footprint: []string{"src/**"}},
				Current:  w2,
				ChangeSet: worlds.ChangeSet{Changes: []worlds.ManifestChange{
					{Path: "src/a.go", Kind: worlds.Modified, Before: "same", After: "same"},
				}},
				Now: now,
			},
			want: graph.StandingCarried,
		},
		{
			name: "symbol footprint fails closed even with no changes",
			in: graph.StandingInput{
				Evidence: specv1.Evidence{World: w1, Footprint: []string{"sym:pkg/auth.Verify"}},
				Current:  w2,
				Now:      now,
			},
			want:    graph.StandingStale,
			reasons: []graph.StandingReason{{Change: graph.ReasonWorldChanged}},
		},
		{
			name: "invalid pattern fails closed even with no changes",
			in: graph.StandingInput{
				Evidence: specv1.Evidence{World: w1, Footprint: []string{"internal/[bad"}},
				Current:  w2,
				Now:      now,
			},
			want:    graph.StandingStale,
			reasons: []graph.StandingReason{{Change: graph.ReasonWorldChanged}},
		},
		{
			name: "empty footprint with ChangeSet still reports whole-world reason",
			in: graph.StandingInput{
				Evidence: specv1.Evidence{World: w1},
				Current:  w2,
				ChangeSet: worlds.ChangeSet{Changes: []worlds.ManifestChange{
					{Path: "docs/readme.md", Kind: worlds.Added, After: "111"},
				}},
				Now: now,
			},
			want:    graph.StandingStale,
			reasons: []graph.StandingReason{{Change: graph.ReasonWorldChanged}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reasons := graph.EvaluateStanding(tt.in)
			if got != tt.want {
				t.Fatalf("standing = %q, want %q", got, tt.want)
			}
			if !reflect.DeepEqual(reasons, tt.reasons) {
				t.Fatalf("reasons = %+v, want %+v", reasons, tt.reasons)
			}
		})
	}
}

func TestStandingReasonStringAndAssessmentDetail(t *testing.T) {
	exp := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name       string
		assessment graph.StandingAssessment
		wantSubstr string
	}{
		{"fresh", graph.StandingAssessment{Standing: graph.StandingFresh}, "fresh"},
		{"carried", graph.StandingAssessment{Standing: graph.StandingCarried}, "carried"},
		{"expired", graph.StandingAssessment{Standing: graph.StandingExpired, Evidence: specv1.Evidence{ExpiresAt: exp}}, "2026-12-01T10:00:00Z"},
		{"superseded", graph.StandingAssessment{Standing: graph.StandingSuperseded, SupersededBy: "evd_next"}, "evd_next"},
		{"stale path", graph.StandingAssessment{Standing: graph.StandingStale, Reasons: []graph.StandingReason{{Path: "src/a.go", Change: graph.ChangeModified}}}, "src/a.go (modified)"},
		{"stale whole world", graph.StandingAssessment{Standing: graph.StandingStale, Reasons: []graph.StandingReason{{Change: graph.ReasonWorldChanged}}}, "whole world changed"},
		{"stale uncomparable", graph.StandingAssessment{Standing: graph.StandingStale, UncomparableWorld: true}, "unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.assessment.Detail(); !strings.Contains(got, tc.wantSubstr) {
				t.Fatalf("Detail() = %q, want substring %q", got, tc.wantSubstr)
			}
		})
	}
}

func TestStandingEngineEvaluateAcrossCommitsAndUndo(t *testing.T) {
	env := newAttemptEnv(t)
	ctx := context.Background()
	intent := env.intent(t, specv1.ScopeModeWarn)
	attempt := env.open(t, intent)

	// Commit W1: src/auth.go and docs/readme.md.
	if _, err := env.write(attempt, "src/auth.go", "package auth // v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.write(attempt, "docs/readme.md", "docs v1"); err != nil {
		t.Fatal(err)
	}
	c1, err := env.store.CommitAttempt(ctx, graph.CommitParams{Attempt: attempt.ID, Author: "agent:impl"}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	w1 := c1.Attempt.World

	t0 := time.Now().UTC()
	submit := func(producer string, world specv1.WorldHash, footprint []string, expiresAt time.Time, supersedes string) specv1.Evidence {
		ev, sErr := env.store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
			Attempt:    attempt.ID,
			Producer:   producer,
			World:      world,
			Kind:       specv1.EvidenceKindTestRun,
			Outcome:    specv1.EvidenceOutcomePass,
			Payload:    json.RawMessage(`{"tests":1}`),
			Footprint:  footprint,
			ExpiresAt:  expiresAt,
			Supersedes: supersedes,
		}, env.keys.PrivateKey)
		if sErr != nil {
			t.Fatal(sErr)
		}
		return ev
	}

	evAuth := submit("agent:ci", w1, []string{"src/auth.go"}, time.Time{}, "")
	evDocs := submit("agent:docs", w1, []string{"docs/**"}, time.Time{}, "")
	evWhole := submit("agent:whole", w1, nil, time.Time{}, "")
	evExpiring := submit("agent:ttl", w1, []string{"docs/**"}, t0.Add(time.Hour), "")
	evOld := submit("agent:fix", w1, []string{"src/auth.go"}, time.Time{}, "")
	evNew := submit("agent:fix", w1, []string{"src/auth.go"}, time.Time{}, evOld.ID)

	// On W1 before expiry: non-superseded records are fresh; evOld is superseded.
	eng := env.store.StandingEngine().WithClock(func() time.Time { return t0 })
	curAttempt, err := env.store.GetAttempt(ctx, attempt.ID)
	if err != nil {
		t.Fatal(err)
	}
	assessments, err := eng.EvaluateAll(ctx, []specv1.Evidence{evAuth, evDocs, evWhole, evExpiring, evOld, evNew}, curAttempt.World)
	if err != nil {
		t.Fatal(err)
	}
	if len(assessments) != 6 {
		t.Fatalf("assessments = %d, want 6", len(assessments))
	}
	for _, a := range assessments {
		want := graph.StandingFresh
		if a.Evidence.ID == evOld.ID {
			want = graph.StandingSuperseded
		}
		if a.Standing != want {
			t.Fatalf("on W1 %s: standing = %s, want %s", a.Evidence.ID, a.Standing, want)
		}
	}

	// Commit W2: modify only docs/readme.md.
	if _, err = env.write(attempt, "docs/readme.md", "docs v2"); err != nil {
		t.Fatal(err)
	}
	c2, err := env.store.CommitAttempt(ctx, graph.CommitParams{Attempt: attempt.ID, Author: "agent:impl"}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	w2 := c2.Attempt.World

	// Advance time past evExpiring's TTL.
	tAfterExpiry := t0.Add(2 * time.Hour)
	report, err := graph.BuildAttemptReportAt(ctx, env.store, c2.Attempt, tAfterExpiry)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]graph.EvidenceSummary{}
	for _, s := range report.Evidence {
		byID[s.ID] = s
	}

	// Verify all five states in one report!
	evFresh := submit("agent:fresh", w2, []string{"src/**"}, time.Time{}, "")
	report, err = graph.BuildAttemptReportAt(ctx, env.store, c2.Attempt, tAfterExpiry)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range report.Evidence {
		byID[s.ID] = s
	}

	if got := byID[evFresh.ID]; got.Standing != graph.StandingFresh || !got.Fresh || got.Carried || !got.Counted {
		t.Fatalf("evFresh summary = %+v, want fresh and counted", got)
	}
	if got := byID[evAuth.ID]; got.Standing != graph.StandingCarried || got.Fresh || !got.Carried || !got.Counted {
		t.Fatalf("evAuth summary = %+v, want carried and counted", got)
	}
	if got := byID[evNew.ID]; got.Standing != graph.StandingCarried || !got.Counted {
		t.Fatalf("evNew summary = %+v, want carried and counted", got)
	}
	if got := byID[evDocs.ID]; got.Standing != graph.StandingStale || got.Counted ||
		!reflect.DeepEqual(got.Reasons, []graph.StandingReason{{Path: "docs/readme.md", Change: graph.ChangeModified}}) {
		t.Fatalf("evDocs summary = %+v, want stale with docs/readme.md modified", got)
	}
	if got := byID[evWhole.ID]; got.Standing != graph.StandingStale || got.Counted ||
		!reflect.DeepEqual(got.Reasons, []graph.StandingReason{{Change: graph.ReasonWorldChanged}}) {
		t.Fatalf("evWhole summary = %+v, want stale with world reason", got)
	}
	if got := byID[evExpiring.ID]; got.Standing != graph.StandingExpired || got.Counted || got.Fresh || got.Carried {
		t.Fatalf("evExpiring summary = %+v, want expired and not counted", got)
	}
	if got := byID[evOld.ID]; got.Standing != graph.StandingSuperseded || got.Counted || got.SupersededBy != evNew.ID {
		t.Fatalf("evOld summary = %+v, want superseded by %s", got, evNew.ID)
	}

	// QueryEvidenceAt filters all five states + "counted".
	for filter, wantCount := range map[string]int{
		"":           7,
		"counted":    3, // evFresh + evAuth + evNew
		"fresh":      1, // evFresh
		"carried":    2, // evAuth + evNew
		"stale":      2, // evDocs + evWhole
		"expired":    1, // evExpiring
		"superseded": 1, // evOld
	} {
		views, qErr := env.store.QueryEvidenceAt(ctx, graph.EvidenceFilter{Attempt: attempt.ID, Standing: filter}, tAfterExpiry)
		if qErr != nil {
			t.Fatalf("QueryEvidenceAt(%q): %v", filter, qErr)
		}
		if len(views) != wantCount {
			t.Errorf("QueryEvidenceAt(standing=%q) count = %d, want %d", filter, len(views), wantCount)
		}
	}

	// Undo W2 commit back to W1 before expiry: evDocs and evWhole become fresh again!
	if _, uErr := env.store.RevertOperation(ctx, graph.RevertParams{Attempt: attempt.ID, Author: "agent:impl"}, env.keys.PrivateKey); uErr != nil {
		t.Fatal(uErr)
	}
	restored, err := env.store.GetAttempt(ctx, attempt.ID)
	if err != nil {
		t.Fatal(err)
	}
	if restored.World != w1 {
		t.Fatalf("world after undo = %s, want %s", restored.World, w1)
	}
	afterUndo, err := env.store.StandingEngine().EvaluateAt(ctx, evDocs, "", restored.World, t0)
	if err != nil {
		t.Fatal(err)
	}
	if afterUndo.Standing != graph.StandingFresh {
		t.Fatalf("after undo evDocs standing = %s, want fresh", afterUndo.Standing)
	}
}

func TestStandingEngineHandlesUnknownWorldConservatively(t *testing.T) {
	env := newAttemptEnv(t)
	ctx := context.Background()
	wUnknown := specv1.MustParseWorldHash(strings.Repeat("ab", 32))
	wOther := specv1.MustParseWorldHash(strings.Repeat("cd", 32))
	now := time.Now().UTC()

	evSame := specv1.Evidence{ID: "evd_same", World: wUnknown, Footprint: []string{"src/**"}}
	evCross := specv1.Evidence{ID: "evd_cross", World: wUnknown, Footprint: []string{"src/**"}}

	eng := env.store.StandingEngine()
	aSame, err := eng.EvaluateAt(ctx, evSame, "", wUnknown, now)
	if err != nil || aSame.Standing != graph.StandingFresh {
		t.Fatalf("same unknown world = %+v, %v; want fresh", aSame, err)
	}
	aCross, err := eng.EvaluateAt(ctx, evCross, "", wOther, now)
	if err != nil {
		t.Fatal(err)
	}
	if aCross.Standing != graph.StandingStale || !aCross.UncomparableWorld ||
		!reflect.DeepEqual(aCross.Reasons, []graph.StandingReason{{Change: graph.ReasonWorldChanged}}) {
		t.Fatalf("cross unknown world = %+v, want stale with UncomparableWorld=true", aCross)
	}

	// Nil WorldIndex also falls back conservatively to stale rather than carried.
	nilEng := graph.NewStandingEngine(nil)
	aNil, err := nilEng.EvaluateAt(ctx, evCross, "", wOther, now)
	if err != nil || aNil.Standing != graph.StandingStale || !aNil.UncomparableWorld {
		t.Fatalf("nil WorldIndex = %+v, %v; want stale with UncomparableWorld=true", aNil, err)
	}
}

// Property (docs/plan-m2.md §4 Phase 2.2 + SRS §11.1): across random trees,
// random mutations, random footprints, expiry and supersession:
//  1. Superseded beats everything.
//  2. Expired beats fresh/carried/stale.
//  3. Same world (unexpired, unsuperseded) is always fresh.
//  4. Empty footprint on a changed world is always stale with ReasonWorldChanged.
//  5. Non-empty footprint is NEVER carried when any file matching the
//     footprint differs between the evidence world and the target world, and
//     every matching changed path is reported in Reasons sorted by path.
//  6. Non-empty footprint on a changed world with no matching changes is carried.
func TestPropertyEvaluateStandingSoundness(t *testing.T) {
	r := rand.New(rand.NewSource(42))
	baseTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	universePaths := []string{
		"README.md",
		"go.mod",
		"cmd/mei/main.go",
		"internal/auth/token.go",
		"internal/auth/session.go",
		"internal/auth/oidc/provider.go",
		"internal/billing/charge.go",
		"pkg/crypto/sign.go",
		"pkg/crypto/keys.go",
		"docs/guide.md",
	}
	footprintPool := []string{
		"README.md",
		"cmd/*/main.go",
		"internal/auth/**",
		"internal/auth/token.go",
		"internal/auth/oidc/*.go",
		"internal/billing/**",
		"pkg/crypto/sign.go",
		"pkg/{crypto,worlds}/*.go",
		"docs/**",
		"**",
	}

	var counts [5]int // fresh, carried, stale, expired, superseded
	emptyFootprintStale := 0

	const iterations = 25000
	for iter := range iterations {
		m1 := randomManifestFromPool(r, universePaths)
		var m2 worlds.Manifest
		if r.Intn(6) == 0 {
			m2 = cloneManifest(m1) // force exact same world frequently
		} else {
			m2 = mutateManifest(r, m1, universePaths)
		}
		w1 := hashManifest(m1)
		w2 := hashManifest(m2)
		cs := worlds.DiffManifests(m1, m2)

		var rawFootprint []string
		if r.Intn(6) != 0 { // ~1/6 empty footprint (whole-world)
			n := 1 + r.Intn(4)
			for range n {
				rawFootprint = append(rawFootprint, footprintPool[r.Intn(len(footprintPool))])
			}
		}
		footprint, fpErr := specv1.ParseFootprint(rawFootprint)
		if fpErr != nil {
			t.Fatalf("iter %d: ParseFootprint(%q) failed: %v", iter, rawFootprint, fpErr)
		}

		var expiresAt time.Time
		switch r.Intn(5) {
		case 0:
			expiresAt = baseTime.Add(-time.Duration(1+r.Intn(3600)) * time.Second)
		case 1:
			expiresAt = baseTime // boundary: equal to now is not yet expired
		case 2:
			expiresAt = baseTime.Add(time.Duration(1+r.Intn(3600)) * time.Second)
		}
		supersededBy := ""
		if r.Intn(7) == 0 {
			supersededBy = "evd_next"
		}

		ev := specv1.Evidence{
			World:     w1,
			Footprint: footprint,
			ExpiresAt: expiresAt,
		}
		got, reasons := graph.EvaluateStanding(graph.StandingInput{
			Evidence:     ev,
			SupersededBy: supersededBy,
			Current:      w2,
			ChangeSet:    cs,
			Now:          baseTime,
		})

		// Independent ground-truth oracle computed directly from m1 and m2.
		expectedChanged := groundTruthDiff(m1, m2)
		var expectedReasons []graph.StandingReason
		for p, ch := range expectedChanged {
			for _, pat := range footprint {
				if ok, matchErr := doublestar.Match(pat, p); matchErr == nil && ok {
					expectedReasons = append(expectedReasons, graph.StandingReason{Path: p, Change: ch})
					break
				}
			}
		}
		sort.Slice(expectedReasons, func(i, j int) bool { return expectedReasons[i].Path < expectedReasons[j].Path })

		switch {
		case supersededBy != "":
			counts[4]++
			if got != graph.StandingSuperseded || len(reasons) != 0 || got.Counts() {
				t.Fatalf("iter %d: superseded invariant failed: got (%q, %+v)", iter, got, reasons)
			}
		case !expiresAt.IsZero() && baseTime.After(expiresAt):
			counts[3]++
			if got != graph.StandingExpired || len(reasons) != 0 || got.Counts() {
				t.Fatalf("iter %d: expired invariant failed: got (%q, %+v)", iter, got, reasons)
			}
		case w1 == w2:
			counts[0]++
			if got != graph.StandingFresh || len(reasons) != 0 || !got.Counts() {
				t.Fatalf("iter %d: fresh invariant failed: got (%q, %+v)", iter, got, reasons)
			}
		case len(footprint) == 0:
			counts[2]++
			emptyFootprintStale++
			want := []graph.StandingReason{{Change: graph.ReasonWorldChanged}}
			if got != graph.StandingStale || !reflect.DeepEqual(reasons, want) || got.Counts() {
				t.Fatalf("iter %d: empty footprint invariant failed: got (%q, %+v), want (%q, %+v)", iter, got, reasons, graph.StandingStale, want)
			}
		case len(expectedReasons) > 0:
			counts[2]++
			if got == graph.StandingCarried {
				t.Fatalf("iter %d: SOUNDNESS VIOLATION: evidence marked carried while footprint files %+v changed", iter, expectedReasons)
			}
			if got != graph.StandingStale || !reflect.DeepEqual(reasons, expectedReasons) || got.Counts() {
				t.Fatalf("iter %d: stale invariant failed: got (%q, %+v), want (%q, %+v)", iter, got, reasons, graph.StandingStale, expectedReasons)
			}
		default:
			counts[1]++
			if got != graph.StandingCarried || len(reasons) != 0 || !got.Counts() {
				t.Fatalf("iter %d: carried invariant failed: got (%q, %+v)", iter, got, reasons)
			}
		}
	}

	for i, name := range []string{"fresh", "carried", "stale", "expired", "superseded"} {
		if counts[i] < 500 {
			t.Fatalf("property test under-exercised %s: only %d hits", name, counts[i])
		}
	}
	if emptyFootprintStale < 300 {
		t.Fatalf("property test under-exercised empty-footprint stale: %d hits", emptyFootprintStale)
	}
}

// Property test exercising the full StandingEngine + WorldIndex + SQLite Store
// pipeline across real commits, files, footprints, TTLs, and supersessions.
func TestPropertyStandingEngineWithStoreAndWorldIndex(t *testing.T) {
	r := rand.New(rand.NewSource(99))
	ctx := context.Background()
	paths := []string{"src/a.go", "src/b.go", "src/sub/c.go", "docs/readme.md", "go.mod"}
	footprints := [][]string{
		nil,
		{"src/a.go"},
		{"src/**"},
		{"docs/**"},
		{"src/sub/*.go", "go.mod"},
	}

	var hitFresh, hitCarried, hitStale, hitExpired, hitSuperseded int
	for iter := range 150 {
		env := newAttemptEnv(t)
		intent := env.intent(t, specv1.ScopeModeWarn)
		attempt := env.open(t, intent)

		// Write initial files and commit W1.
		m1 := map[string]string{}
		for _, p := range paths {
			if r.Intn(4) == 0 {
				continue
			}
			content := fmt.Sprintf("v1-%d-%s", iter, p)
			m1[p] = content
			if _, err := env.write(attempt, p, content); err != nil {
				t.Fatal(err)
			}
		}
		if len(m1) == 0 {
			m1["src/a.go"] = "seed"
			if _, err := env.write(attempt, "src/a.go", "seed"); err != nil {
				t.Fatal(err)
			}
		}
		c1, err := env.store.CommitAttempt(ctx, graph.CommitParams{Attempt: attempt.ID, Author: "agent:impl"}, env.keys.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		w1 := c1.Attempt.World

		// Submit a batch of evidence records against W1.
		tBase := time.Now().UTC()
		tNow := tBase.Add(2 * time.Hour)
		type specCase struct {
			ev         specv1.Evidence
			fp         []string
			expired    bool
			superseded bool
		}
		var submitted []specCase
		for idx, fp := range footprints {
			var exp time.Time
			expired := r.Intn(5) == 0
			if expired {
				exp = tBase.Add(time.Hour)
			} else if r.Intn(2) == 0 {
				exp = tBase.Add(5 * time.Hour)
			}
			producer := fmt.Sprintf("agent:p%d", idx)
			ev, sErr := env.store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
				Attempt:   attempt.ID,
				Producer:  producer,
				World:     w1,
				Kind:      specv1.EvidenceKindTestRun,
				Outcome:   specv1.EvidenceOutcomePass,
				Payload:   json.RawMessage(`{"tests":1}`),
				Footprint: fp,
				ExpiresAt: exp,
			}, env.keys.PrivateKey)
			if sErr != nil {
				t.Fatal(sErr)
			}
			superseded := r.Intn(5) == 0
			submitted = append(submitted, specCase{ev: ev, fp: ev.Footprint, expired: expired, superseded: superseded})
			if superseded {
				nextEv, nextErr := env.store.SubmitEvidence(ctx, graph.SubmitEvidenceParams{
					Attempt:    attempt.ID,
					Producer:   producer,
					World:      w1,
					Kind:       specv1.EvidenceKindTestRun,
					Outcome:    specv1.EvidenceOutcomePass,
					Payload:    json.RawMessage(`{"tests":2}`),
					Footprint:  fp,
					Supersedes: ev.ID,
				}, env.keys.PrivateKey)
				if nextErr != nil {
					t.Fatal(nextErr)
				}
				submitted = append(submitted, specCase{ev: nextEv, fp: nextEv.Footprint})
			}
		}

		// Optionally mutate files and commit W2.
		m2 := map[string]string{}
		for k, v := range m1 {
			m2[k] = v
		}
		if r.Intn(5) != 0 {
			for _, p := range paths {
				switch r.Intn(5) {
				case 0: // modify or add
					val := fmt.Sprintf("v2-%d-%s", iter, p)
					m2[p] = val
					if _, wErr := env.write(attempt, p, val); wErr != nil {
						t.Fatal(wErr)
					}
				case 1: // delete if present
					if _, ok := m2[p]; ok {
						delete(m2, p)
						if _, wErr := env.store.WriteFile(ctx, graph.WriteParams{
							Attempt: attempt.ID, Author: "agent:impl", Path: p, Delete: true,
						}, env.keys.PrivateKey); wErr != nil {
							t.Fatal(wErr)
						}
					}
				}
			}
		}
		c2, err := env.store.CommitAttempt(ctx, graph.CommitParams{Attempt: attempt.ID, Author: "agent:impl"}, env.keys.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		w2 := c2.Attempt.World

		report, err := graph.BuildAttemptReportAt(ctx, env.store, c2.Attempt, tNow)
		if err != nil {
			t.Fatal(err)
		}
		byID := make(map[string]graph.EvidenceSummary, len(report.Evidence))
		for _, s := range report.Evidence {
			byID[s.ID] = s
		}

		for _, sc := range submitted {
			got := byID[sc.ev.ID]
			switch {
			case sc.superseded:
				hitSuperseded++
				if got.Standing != graph.StandingSuperseded || got.Counted {
					t.Fatalf("iter %d: %s got %+v, want superseded", iter, sc.ev.ID, got)
				}
			case sc.expired:
				hitExpired++
				if got.Standing != graph.StandingExpired || got.Counted {
					t.Fatalf("iter %d: %s got %+v, want expired", iter, sc.ev.ID, got)
				}
			case w1 == w2:
				hitFresh++
				if got.Standing != graph.StandingFresh || !got.Counted || !got.Fresh {
					t.Fatalf("iter %d: %s got %+v, want fresh", iter, sc.ev.ID, got)
				}
			case len(sc.fp) == 0:
				hitStale++
				if got.Standing != graph.StandingStale || got.Counted {
					t.Fatalf("iter %d: %s (empty footprint) got %+v, want stale", iter, sc.ev.ID, got)
				}
			default:
				depChanged := false
				for _, p := range paths {
					if m1[p] == m2[p] {
						continue
					}
					for _, pat := range sc.fp {
						if ok, mErr := doublestar.Match(pat, p); mErr == nil && ok {
							depChanged = true
							break
						}
					}
				}
				if depChanged {
					hitStale++
					if got.Standing != graph.StandingStale || got.Counted || len(got.Reasons) == 0 {
						t.Fatalf("iter %d: %s got %+v, want stale with reasons", iter, sc.ev.ID, got)
					}
				} else {
					hitCarried++
					if got.Standing != graph.StandingCarried || !got.Counted || !got.Carried {
						t.Fatalf("iter %d: %s got %+v, want carried", iter, sc.ev.ID, got)
					}
				}
			}
		}
	}

	if hitFresh == 0 || hitCarried == 0 || hitStale == 0 || hitExpired == 0 || hitSuperseded == 0 {
		t.Fatalf("missing state coverage: fresh=%d carried=%d stale=%d expired=%d superseded=%d",
			hitFresh, hitCarried, hitStale, hitExpired, hitSuperseded)
	}
}

func randomManifestFromPool(r *rand.Rand, pool []string) worlds.Manifest {
	m := make(worlds.Manifest)
	for _, p := range pool {
		if r.Intn(2) == 0 {
			m[p] = digestOf(fmt.Sprintf("%s:%d", p, r.Intn(3)))
		}
	}
	return m
}

func mutateManifest(r *rand.Rand, base worlds.Manifest, pool []string) worlds.Manifest {
	out := cloneManifest(base)
	for _, p := range pool {
		switch r.Intn(6) {
		case 0: // modify or add
			out[p] = digestOf(fmt.Sprintf("%s:mut:%d", p, r.Intn(5)))
		case 1: // delete
			delete(out, p)
		}
	}
	return out
}

func cloneManifest(m worlds.Manifest) worlds.Manifest {
	out := make(worlds.Manifest, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hashManifest(m worlds.Manifest) specv1.WorldHash {
	paths := make([]string, 0, len(m))
	for p := range m {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := worlds.NewHasher()
	for _, p := range paths {
		if err := h.Add(p, []byte(m[p])); err != nil {
			panic(err)
		}
	}
	return h.Sum()
}

func groundTruthDiff(before, after worlds.Manifest) map[string]string {
	out := map[string]string{}
	for p, d := range after {
		old, ok := before[p]
		switch {
		case !ok:
			out[p] = graph.ChangeAdded
		case old != d:
			out[p] = graph.ChangeModified
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			out[p] = graph.ChangeDeleted
		}
	}
	return out
}
