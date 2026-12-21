package graph_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mindfire-test/meiosis/internal/graph"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

func (d *delivery) refStanding(t *testing.T) graph.RefStanding {
	t.Helper()
	got, err := d.env.store.RefStanding(context.Background(), graph.RefStandingParams{
		Repo: "r", Ref: mainRef, Requirements: graph.DefaultRequirements(), Now: time.Time{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func pinnedSpec(t *testing.T, content string) specv1.ContextPin {
	t.Helper()
	pin, err := graph.NewContextPin("docs/spec.md", specv1.ContextPinKindSpec, []byte(content))
	if err != nil {
		t.Fatal(err)
	}
	return pin
}

func TestRefStandingReportsNothingStaleWhileChangesHold(t *testing.T) {
	d := newDelivery(t, baseFiles, nil)
	d.push(t, baseFiles, "human:dev")
	d.evidence(t, d.attempt.World, []string{"src/a.go"}, nil)
	d.push(t, with(baseFiles, "docs/notes.md", "unrelated\n"), "human:other")

	got := d.refStanding(t)
	if len(got.Changes) != 1 || got.Changes[0].Attempt != d.attempt.ID || got.Changes[0].State != graph.ChangeVerified {
		t.Fatalf("changes = %+v, want the one delivered change, verified", got.Changes)
	}
	if len(got.Stale) != 0 || len(got.StaleIntents) != 0 {
		t.Fatalf("stale = %+v intents = %v, want none", got.Stale, got.StaleIntents)
	}
}

func TestAChangedPinMakesDeliveredAndInFlightAttemptsAndTheirIntentStale(t *testing.T) {
	files := with(baseFiles, "docs/spec.md", "spec v1\n")
	d := newDelivery(t, files, []specv1.ContextPin{pinnedSpec(t, "spec v1\n")})
	d.push(t, files, "human:dev")
	d.evidence(t, d.attempt.World, []string{"src/a.go"}, nil)
	inFlight, err := d.env.store.OpenAttempt(context.Background(), graph.OpenAttemptParams{Intent: d.intent.ID, Author: "agent:other"}, d.env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	culprit := d.push(t, with(files, "docs/spec.md", "spec v2\n"), "human:author")

	got := d.refStanding(t)
	if len(got.Stale) != 2 {
		t.Fatalf("stale = %+v, want the delivered and the in-flight attempt", got.Stale)
	}
	byAttempt := map[string]graph.StaleDependent{}
	for _, s := range got.Stale {
		byAttempt[s.Attempt] = s
	}
	for id, landed := range map[string]bool{d.attempt.ID: true, inFlight.ID: false} {
		s, ok := byAttempt[id]
		if !ok || s.Landed != landed || s.Cause != graph.CauseContextPin || s.Invalidation == nil ||
			s.Invalidation.Commit != culprit.NewCommit || s.Invalidation.Path != "docs/spec.md" || len(s.Pins) != 1 {
			t.Fatalf("attempt %s: %+v (invalidation %+v), want stale from the pin, blaming %s", id, s, s.Invalidation, culprit.NewCommit)
		}
	}
	if len(got.StaleIntents) != 1 || got.StaleIntents[0] != d.intent.ID {
		t.Fatalf("stale intents = %v, want %s", got.StaleIntents, d.intent.ID)
	}
}

func TestEvidenceInvalidationIsReportedAsTheCauseOfAStaleDependent(t *testing.T) {
	d := newDelivery(t, baseFiles, nil)
	d.push(t, baseFiles, "human:dev")
	d.evidence(t, d.attempt.World, []string{"src/a.go"}, nil)
	culprit := d.push(t, with(baseFiles, "src/a.go", "package a // changed\n"), "human:mallory")

	got := d.refStanding(t)
	if len(got.Stale) != 1 || got.Stale[0].Cause != graph.CauseEvidence || got.Stale[0].Invalidation == nil ||
		got.Stale[0].Invalidation.Commit != culprit.NewCommit || got.Stale[0].Invalidation.Path != "src/a.go" {
		t.Fatalf("stale = %+v", got.Stale)
	}
}

func TestAPinThatNeverMatchedOnTheRefHasNoPushToBlame(t *testing.T) {
	files := with(baseFiles, "docs/spec.md", "spec v1\n")
	d := newDelivery(t, files, []specv1.ContextPin{pinnedSpec(t, "spec v1\n")})
	d.push(t, with(baseFiles, "docs/spec.md", "a different spec\n"), "human:dev")

	got := d.refStanding(t)
	if len(got.Changes) != 0 {
		t.Fatalf("changes = %+v, want none delivered", got.Changes)
	}
	if len(got.Stale) != 1 || got.Stale[0].Landed || got.Stale[0].Invalidation != nil || got.Stale[0].Pins[0].Status != graph.PinChanged {
		t.Fatalf("stale = %+v, want the in-flight attempt stale with no culprit", got.Stale)
	}
}

func TestRefStandingOfAnEmptyRefAndMissingInputs(t *testing.T) {
	env := newAttemptEnv(t)
	got, err := env.store.RefStanding(context.Background(), graph.RefStandingParams{Repo: "r", Ref: mainRef})
	if err != nil || len(got.Changes) != 0 || len(got.Stale) != 0 || got.Head != (specv1.WorldHash{}) {
		t.Fatalf("empty ref: %+v, %v", got, err)
	}
	for _, p := range []graph.RefStandingParams{{}, {Repo: "r"}, {Ref: mainRef}} {
		if _, err := env.store.RefStanding(context.Background(), p); !errors.Is(err, graph.ErrInvalidParams) {
			t.Fatalf("RefStanding(%+v) error = %v, want ErrInvalidParams", p, err)
		}
	}
}
