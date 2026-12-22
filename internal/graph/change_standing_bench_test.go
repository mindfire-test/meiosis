package graph_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/mindfire-test/meiosis/internal/graph"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

// Size of the history the standing budget is measured on: a ref that has moved
// many times since the change landed, over a tree of a realistic size.
const (
	budgetFiles  = 300
	budgetPushes = 200
	// standingBudget is NFR-1.4: recomputing one change's standing stays under
	// 200 ms at the 99th percentile.
	standingBudget = 200 * time.Millisecond
)

// longHistory delivers a change with footprinted evidence and a pinned spec,
// then moves the ref budgetPushes times with unrelated edits. The last push
// changes a footprint file, so judging the change walks the whole history to
// find the culprit: the worst case.
func longHistory(t testing.TB) *delivery {
	t.Helper()
	files := map[string]string{"docs/spec.md": "spec\n"}
	for i := range budgetFiles {
		files[fmt.Sprintf("src/p%d/f%d.go", i%20, i)] = fmt.Sprintf("package p // %d\n", i)
	}
	pin, err := graph.NewContextPin("docs/spec.md", specv1.ContextPinKindSpec, []byte("spec\n"))
	if err != nil {
		t.Fatal(err)
	}
	d := newDelivery(t, files, []specv1.ContextPin{pin})
	d.push(t, files, "human:dev")
	for i := range 5 {
		d.evidence(t, d.attempt.World, []string{fmt.Sprintf("src/p%d/**", i)}, nil)
	}
	for i := range budgetPushes - 2 {
		files = with(files, fmt.Sprintf("notes/n%d.md", i%10), fmt.Sprintf("edit %d\n", i))
		d.push(t, files, "human:other")
	}
	for i := range 5 {
		files = with(files, fmt.Sprintf("src/p%d/f%d.go", i, i), "package p // changed\n")
	}
	d.push(t, files, "human:mallory")
	return d
}

func (d *delivery) standingErr() (graph.ChangeStanding, error) {
	return d.env.store.ChangeStanding(context.Background(), graph.ChangeStandingParams{
		Attempt: d.attempt.ID, Repo: "r", Ref: mainRef, Requirements: graph.DefaultRequirements(),
	})
}

// TestChangeStandingRecomputationStaysUnderBudget enforces NFR-1.4 in CI.
func TestChangeStandingRecomputationStaysUnderBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a long ref history")
	}
	if raceEnabled {
		t.Skip("timing under the race detector says nothing about NFR-1.4; make budget runs this without it")
	}
	d := longHistory(t)
	got, err := d.standingErr()
	if err != nil {
		t.Fatal(err)
	}
	if got.State != graph.ChangeStale || got.Invalidation == nil || got.Invalidation.PushedBy != "human:mallory" {
		t.Fatalf("fixture: standing = %+v, want stale blaming the last push", got)
	}

	const runs = 100
	took := make([]time.Duration, 0, runs)
	for range runs {
		started := time.Now()
		if _, err = d.standingErr(); err != nil {
			t.Fatal(err)
		}
		took = append(took, time.Since(started))
	}
	slices.Sort(took)
	p99 := took[runs*99/100-1]
	t.Logf("change standing over %d pushes: p50 %v, p99 %v", budgetPushes, took[runs/2], p99)
	if p99 > standingBudget {
		t.Fatalf("p99 %v exceeds the %v budget (NFR-1.4)", p99, standingBudget)
	}
}

func BenchmarkChangeStanding(b *testing.B) {
	d := longHistory(b)
	b.ResetTimer()
	for range b.N {
		if _, err := d.standingErr(); err != nil {
			b.Fatal(err)
		}
	}
}
