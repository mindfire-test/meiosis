package graph

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"

	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/worlds"
)

// Standing is where one evidence record stands against the current world
// (docs/plan-m2.md §3.5). It is computed on read and never stored.
type Standing string

// Standing states, in the order EvaluateStanding checks them.
const (
	// StandingSuperseded: a later record by the same producer corrects this
	// one (FR-4.12).
	StandingSuperseded Standing = "superseded"
	// StandingExpired: expires_at has passed, whatever the code did (FR-4.11).
	StandingExpired Standing = "expired"
	// StandingFresh: produced against the current world.
	StandingFresh Standing = "fresh"
	// StandingStale: something the evidence depends on changed (FR-4.7).
	StandingStale Standing = "stale"
	// StandingCarried: the world moved, but nothing in the footprint changed.
	StandingCarried Standing = "carried"
)

// Counts reports whether evidence in this standing may satisfy a policy:
// only fresh and carried evidence does.
func (s Standing) Counts() bool {
	return s == StandingFresh || s == StandingCarried
}

// ReasonWorldChanged is the Change of the single reason given when evidence
// with an empty footprint (it depends on the whole world) goes stale.
const ReasonWorldChanged = "world"

// StandingReason explains a stale standing: a path the evidence depends on
// and how it changed (ChangeAdded, ChangeModified, ChangeDeleted), or, for a
// whole-world footprint, an empty Path and ReasonWorldChanged.
type StandingReason struct {
	Path   string `json:"path,omitempty"`
	Change string `json:"change"`
}

// String returns a human-readable description of the invalidation reason.
func (r StandingReason) String() string {
	if r.Change == ReasonWorldChanged && r.Path == "" {
		return "whole world changed (no footprint)"
	}
	if r.Path == "" {
		return r.Change
	}
	return r.Path + " (" + r.Change + ")"
}

// StandingInput is everything EvaluateStanding needs. It holds no store or
// clock, so the same input always gives the same answer.
//
// ChangeSet is the preferred diff representation (from worlds.DiffManifests or
// WorldIndex.DiffWorlds); Changes is honoured when ChangeSet is empty.
type StandingInput struct {
	Evidence     specv1.Evidence
	SupersededBy string
	Current      specv1.WorldHash
	ChangeSet    worlds.ChangeSet
	Changes      []FileChange
	Now          time.Time
}

// EvaluateStanding classifies one evidence record. The rules are checked in
// order and the first match wins:
//
//  1. superseded: SupersededBy is set
//  2. expired: ExpiresAt is set and Now is after it
//  3. fresh: Evidence.World equals Current
//  4. stale: the footprint is empty (whole world), or an entry matches a
//     changed path
//  5. carried: the world moved, but no footprint entry matches a changed path
//
// Reasons are returned only for stale, sorted by path, and there is always at
// least one.
func EvaluateStanding(in StandingInput) (Standing, []StandingReason) {
	e := in.Evidence
	switch {
	case in.SupersededBy != "":
		return StandingSuperseded, nil
	case !e.ExpiresAt.IsZero() && in.Now.After(e.ExpiresAt):
		return StandingExpired, nil
	case e.World == in.Current:
		return StandingFresh, nil
	case len(e.Footprint) == 0:
		return StandingStale, []StandingReason{{Change: ReasonWorldChanged}}
	}

	var reasons []StandingReason
	var seen map[StandingReason]bool
	addMatch := func(path, change string) {
		if !footprintMatches(e.Footprint, path) {
			return
		}
		r := StandingReason{Path: path, Change: change}
		if seen == nil {
			seen = make(map[StandingReason]bool)
		}
		if !seen[r] {
			seen[r] = true
			reasons = append(reasons, r)
		}
	}

	if len(in.ChangeSet.Changes) > 0 {
		for _, c := range in.ChangeSet.Changes {
			if c.Kind == worlds.Modified && c.Before != "" && c.Before == c.After {
				continue
			}
			addMatch(c.Path, string(c.Kind))
		}
	} else {
		for _, c := range in.Changes {
			addMatch(c.Path, c.Status)
		}
	}

	if len(reasons) == 0 {
		if hasInvalidFootprint(e.Footprint) {
			return StandingStale, []StandingReason{{Change: ReasonWorldChanged}}
		}
		return StandingCarried, nil
	}
	sort.Slice(reasons, func(i, j int) bool {
		if reasons[i].Path != reasons[j].Path {
			return reasons[i].Path < reasons[j].Path
		}
		return reasons[i].Change < reasons[j].Change
	})
	return StandingStale, reasons
}

// footprintMatches reports whether any footprint entry matches path. An exact
// path matches itself as a pattern. An entry that cannot be evaluated in M2
// (such as a reserved symbol footprint or an invalid pattern in a legacy record)
// counts as a match: when in doubt, the evidence goes stale rather than being
// carried.
func footprintMatches(footprint []string, path string) bool {
	for _, entry := range footprint {
		if strings.HasPrefix(entry, specv1.SymbolFootprintPrefix) {
			return true
		}
		ok, err := doublestar.Match(entry, path)
		if err != nil || ok {
			return true
		}
	}
	return false
}

func hasInvalidFootprint(footprint []string) bool {
	for _, entry := range footprint {
		if strings.HasPrefix(entry, specv1.SymbolFootprintPrefix) || !doublestar.ValidatePattern(entry) {
			return true
		}
	}
	return false
}

// StandingAssessment is the complete evaluation of one evidence record against
// a target world.
type StandingAssessment struct {
	Evidence          specv1.Evidence  `json:"evidence"`
	Standing          Standing         `json:"standing"`
	Reasons           []StandingReason `json:"reasons,omitempty"`
	SupersededBy      string           `json:"superseded_by,omitempty"`
	UncomparableWorld bool             `json:"uncomparable_world,omitempty"`
}

// Detail returns a concise human-readable explanation of the assessment.
func (a StandingAssessment) Detail() string {
	switch a.Standing {
	case StandingFresh:
		return "fresh (bound to current world)"
	case StandingCarried:
		return "carried (world moved, dependencies unchanged)"
	case StandingExpired:
		if !a.Evidence.ExpiresAt.IsZero() {
			return "expired at " + a.Evidence.ExpiresAt.UTC().Format(time.RFC3339)
		}
		return "expired"
	case StandingSuperseded:
		if a.SupersededBy != "" {
			return "superseded by " + a.SupersededBy
		}
		return "superseded"
	case StandingStale:
		if a.UncomparableWorld {
			return "stale: world manifest unavailable"
		}
		parts := make([]string, len(a.Reasons))
		for i, r := range a.Reasons {
			parts[i] = r.String()
		}
		return "stale: " + strings.Join(parts, ", ")
	default:
		return string(a.Standing)
	}
}

// StandingEngine automatically determines whether evidence remains valid when
// repository files change by comparing evidence footprints against ChangeSets
// retrieved from a WorldIndex.
type StandingEngine struct {
	worlds WorldIndex
	now    func() time.Time
}

// NewStandingEngine returns a StandingEngine backed by index. When index is
// nil, cross-world footprint comparisons fall back conservatively to stale.
func NewStandingEngine(index WorldIndex) *StandingEngine {
	return &StandingEngine{
		worlds: index,
		now:    func() time.Time { return time.Now().UTC() },
	}
}

// StandingEngine returns a StandingEngine backed by the store's WorldIndex.
func (s *Store) StandingEngine() *StandingEngine {
	return NewStandingEngine(s.WorldIndex())
}

// WithClock returns a copy of e that reads the current time from now.
func (e *StandingEngine) WithClock(now func() time.Time) *StandingEngine {
	if now == nil {
		return e
	}
	return &StandingEngine{worlds: e.worlds, now: now}
}

func (e *StandingEngine) currentTime() time.Time {
	if e != nil && e.now != nil {
		return e.now()
	}
	return time.Now().UTC()
}

// Evaluate assesses one evidence record against targetWorld using the engine's
// clock.
func (e *StandingEngine) Evaluate(ctx context.Context, ev specv1.Evidence, supersededBy string, targetWorld specv1.WorldHash) (StandingAssessment, error) {
	return e.EvaluateAt(ctx, ev, supersededBy, targetWorld, e.currentTime())
}

// EvaluateAt assesses one evidence record against targetWorld as of now.
func (e *StandingEngine) EvaluateAt(ctx context.Context, ev specv1.Evidence, supersededBy string, targetWorld specv1.WorldHash, now time.Time) (StandingAssessment, error) {
	cache := make(map[worldPair]cachedDiff, 1)
	return e.assessOne(ctx, ev, supersededBy, targetWorld, true, now, cache)
}

// EvaluateAll assesses every record against targetWorld, automatically
// resolving supersession across records and caching world diffs.
func (e *StandingEngine) EvaluateAll(ctx context.Context, records []specv1.Evidence, targetWorld specv1.WorldHash) ([]StandingAssessment, error) {
	return e.EvaluateAllAt(ctx, records, targetWorld, e.currentTime())
}

// EvaluateAllAt assesses every record against targetWorld as of now, resolving
// supersession across records and caching world diffs.
func (e *StandingEngine) EvaluateAllAt(ctx context.Context, records []specv1.Evidence, targetWorld specv1.WorldHash, now time.Time) ([]StandingAssessment, error) {
	return e.evaluateBatch(ctx, records, func(specv1.Evidence) (specv1.WorldHash, bool) {
		return targetWorld, true
	}, now)
}

// EvaluateForAttempts assesses records potentially belonging to different
// attempts, resolving each attempt's target world from attempts.
func (e *StandingEngine) EvaluateForAttempts(ctx context.Context, records []specv1.Evidence, attempts []specv1.Attempt, now time.Time) ([]StandingAssessment, error) {
	if now.IsZero() {
		now = e.currentTime()
	}
	targets := make(map[string]specv1.WorldHash, len(attempts))
	for _, a := range attempts {
		targets[a.ID] = a.World
	}
	return e.evaluateBatch(ctx, records, func(ev specv1.Evidence) (specv1.WorldHash, bool) {
		w, ok := targets[ev.Attempt]
		return w, ok
	}, now)
}

type worldPair struct {
	from, to specv1.WorldHash
}

type cachedDiff struct {
	changes worlds.ChangeSet
	unknown bool
}

func (e *StandingEngine) evaluateBatch(
	ctx context.Context,
	records []specv1.Evidence,
	targetOf func(specv1.Evidence) (specv1.WorldHash, bool),
	now time.Time,
) ([]StandingAssessment, error) {
	superseded := SupersededBy(records)
	cache := make(map[worldPair]cachedDiff)
	out := make([]StandingAssessment, 0, len(records))
	for _, ev := range records {
		target, hasTarget := targetOf(ev)
		a, err := e.assessOne(ctx, ev, superseded[ev.ID], target, hasTarget, now, cache)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func (e *StandingEngine) assessOne(
	ctx context.Context,
	ev specv1.Evidence,
	supersededBy string,
	target specv1.WorldHash,
	hasTarget bool,
	now time.Time,
	cache map[worldPair]cachedDiff,
) (StandingAssessment, error) {
	// Check cheap, manifest-free rules before touching WorldIndex.
	switch {
	case supersededBy != "":
		return StandingAssessment{Evidence: ev, Standing: StandingSuperseded, SupersededBy: supersededBy}, nil
	case !ev.ExpiresAt.IsZero() && now.After(ev.ExpiresAt):
		return StandingAssessment{Evidence: ev, Standing: StandingExpired}, nil
	case !hasTarget:
		return StandingAssessment{
			Evidence:          ev,
			Standing:          StandingStale,
			Reasons:           []StandingReason{{Change: ReasonWorldChanged}},
			UncomparableWorld: true,
		}, nil
	case ev.World == target:
		return StandingAssessment{Evidence: ev, Standing: StandingFresh}, nil
	case len(ev.Footprint) == 0:
		return StandingAssessment{
			Evidence: ev,
			Standing: StandingStale,
			Reasons:  []StandingReason{{Change: ReasonWorldChanged}},
		}, nil
	}

	diff, err := e.diffCached(ctx, ev.World, target, cache)
	if err != nil {
		return StandingAssessment{}, err
	}
	if diff.unknown {
		// Soundness: if either world's manifest is unavailable, never mark
		// evidence carried when its dependencies cannot be verified.
		return StandingAssessment{
			Evidence:          ev,
			Standing:          StandingStale,
			Reasons:           []StandingReason{{Change: ReasonWorldChanged}},
			UncomparableWorld: true,
		}, nil
	}

	st, reasons := EvaluateStanding(StandingInput{
		Evidence:     ev,
		SupersededBy: supersededBy,
		Current:      target,
		ChangeSet:    diff.changes,
		Now:          now,
	})
	return StandingAssessment{
		Evidence:     ev,
		Standing:     st,
		Reasons:      reasons,
		SupersededBy: supersededBy,
	}, nil
}

func (e *StandingEngine) diffCached(ctx context.Context, from, to specv1.WorldHash, cache map[worldPair]cachedDiff) (cachedDiff, error) {
	key := worldPair{from: from, to: to}
	if cached, ok := cache[key]; ok {
		return cached, nil
	}
	if e == nil || e.worlds == nil {
		d := cachedDiff{unknown: true}
		cache[key] = d
		return d, nil
	}
	cs, err := e.worlds.DiffWorlds(ctx, from, to)
	if errors.Is(err, ErrUnknownWorld) {
		d := cachedDiff{unknown: true}
		cache[key] = d
		return d, nil
	}
	if err != nil {
		return cachedDiff{}, err
	}
	d := cachedDiff{changes: cs}
	cache[key] = d
	return d, nil
}
