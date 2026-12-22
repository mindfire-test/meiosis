package pushhook

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/mindfire-test/meiosis/internal/graph"
	"github.com/mindfire-test/meiosis/internal/repoconfig"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

// checkProtectedRef enforces issue #75 for one planned update. Unprotected
// refs are a no-op. A protected ref needs an attempt for the pushed world, a
// latest merge verdict decided on that world, still-counting supporting
// evidence, and a base world that matches the ref tip being moved from.
func (s *session) checkProtectedRef(ctx context.Context, p plan) []string {
	cfgDir := filepath.Dir(s.env.DB)
	if !repoconfig.IsProtected(cfgDir, p.Ref) {
		return nil
	}

	attempt, err := s.store.AttemptForWorld(ctx, p.World)
	if errors.Is(err, graph.ErrNoAttemptForWorld) {
		return []string{fmt.Sprintf("%s: protected ref requires a merge verdict for this tree, and no attempt produced world %s", p.Ref, p.World.Short())}
	}
	if err != nil {
		return []string{fmt.Sprintf("%s: cannot look up the attempt for this world: %v", p.Ref, err)}
	}

	verdict, err := s.store.LatestVerdict(ctx, attempt.ID)
	if errors.Is(err, graph.ErrNoVerdict) {
		return []string{fmt.Sprintf("%s: protected ref requires a merge verdict for attempt %s, and none exists", p.Ref, shortID(attempt.ID))}
	}
	if err != nil {
		return []string{fmt.Sprintf("%s: cannot load the verdict for attempt %s: %v", p.Ref, shortID(attempt.ID), err)}
	}
	if verdict.Decision != specv1.VerdictDecisionMerge {
		return []string{fmt.Sprintf("%s: protected ref requires a merge verdict; attempt %s has decision %s", p.Ref, shortID(attempt.ID), verdict.Decision)}
	}
	if verdict.World == nil || *verdict.World != p.World {
		return []string{fmt.Sprintf("%s: protected ref requires a merge verdict for world %s; the latest verdict for attempt %s was not decided on it, so request a merge again", p.Ref, p.World.Short(), shortID(attempt.ID))}
	}
	if err = verifyEvidenceStillCounts(ctx, s.store, attempt, verdict); err != nil {
		return []string{fmt.Sprintf("%s: %v", p.Ref, err)}
	}
	if p.BaseWorld != nil && attempt.BaseWorld != *p.BaseWorld {
		return []string{fmt.Sprintf("%s: rebase required: the attempt's base world %s is behind the tip (%s)", p.Ref, attempt.BaseWorld.Short(), p.BaseWorld.Short())}
	}
	return nil
}

// verifyEvidenceStillCounts refuses a protected push when supporting evidence
// has gone stale since the merge verdict was recorded. Human reviews that
// overrode an escalate do not re-require independent test evidence.
func verifyEvidenceStillCounts(ctx context.Context, store *graph.Store, attempt specv1.Attempt, verdict specv1.Verdict) error {
	if verdict.PolicyRef == graph.HumanReviewPolicyRef {
		return nil
	}
	standing, err := store.StandingFor(ctx, attempt.ID)
	if err != nil {
		return fmt.Errorf("cannot recompute evidence standing for attempt %s: %w", shortID(attempt.ID), err)
	}
	var lapsed *graph.EvidenceStanding
	for i, e := range standing {
		if !e.Evidence.Independent || e.Evidence.Outcome != specv1.EvidenceOutcomePass || e.Evidence.Kind != specv1.EvidenceKindTestRun {
			continue
		}
		if e.Counts() {
			return nil
		}
		if lapsed == nil {
			lapsed = &standing[i]
		}
	}
	if lapsed != nil {
		return fmt.Errorf("supporting evidence %s is %s and no longer counts; refresh tests before pushing to a protected ref", shortID(lapsed.Evidence.ID), lapsed.Standing)
	}
	return fmt.Errorf("no fresh or carried independent test-run evidence remains for attempt %s", shortID(attempt.ID))
}

func shortID(id string) string {
	if len(id) > 16 {
		return id[:16] + "…"
	}
	return id
}
