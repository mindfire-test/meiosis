package graph

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/worlds"
)

// ChangeState is the live standing of a change that was pushed to a ref
// (FR-4.10). It is computed on read against the ref's current tip and never
// stored.
type ChangeState string

// The states a delivered change can be in.
const (
	// ChangeVerified: every requirement is met by evidence that is fresh or
	// carried at the ref's tip, and no pinned context has changed.
	ChangeVerified ChangeState = "verified"
	// ChangeStale: the requirements were met when the change landed, but the
	// evidence no longer holds at the tip, or a pinned document has changed.
	ChangeStale ChangeState = "stale"
	// ChangeUnverified: the requirements were never met, or the change never
	// reached the ref.
	ChangeUnverified ChangeState = "unverified"
)

// Invalidation causes.
const (
	// CauseEvidence: a push changed a path the supporting evidence depends on.
	CauseEvidence = "evidence"
	// CauseContextPin: a push changed a document the intent was written against.
	CauseContextPin = "context_pin"
)

// Requirements are the evidence a change needs before it counts as verified:
// for each kind, an independent passing record that is fresh or carried. They
// are an input, not a policy: whatever evaluates merges decides what to pass.
type Requirements struct {
	Kinds []specv1.EvidenceKind
}

// DefaultRequirements is the conservative M2 default: an independent test run.
func DefaultRequirements() Requirements {
	return Requirements{Kinds: []specv1.EvidenceKind{specv1.EvidenceKindTestRun}}
}

// Invalidation names the first push that broke something a change relied on.
type Invalidation struct {
	Cause string `json:"cause"`
	// Path is the file that changed. It is empty when evidence with no
	// footprint, which depends on the whole world, was invalidated.
	Path string `json:"path,omitempty"`
	// Change is how Path changed: added, modified or deleted, or "world" for a
	// whole-world dependency.
	Change   string `json:"change"`
	Evidence string `json:"evidence,omitempty"`
	Pin      string `json:"pin,omitempty"`

	RefUpdate string    `json:"ref_update"`
	Commit    string    `json:"commit"`
	PushedBy  string    `json:"pushed_by"`
	At        time.Time `json:"at"`
}

// PinStanding is one pinned document compared with the tip's manifest.
type PinStanding struct {
	Ref    string `json:"ref"`
	Kind   string `json:"kind"`
	Status string `json:"status"` // PinMatch, PinChanged, PinMissing or PinUnchecked
	Pinned string `json:"pinned_digest"`
	// Current is the document's digest at the tip; empty when it is missing or
	// was not checked.
	Current string `json:"current_digest,omitempty"`
	// InvalidatedBy is the first push, from the one that delivered the change
	// onward, after which the document no longer had its pinned digest.
	InvalidatedBy *Invalidation `json:"invalidated_by,omitempty"`
}

// LandedChange is the push that delivered a change to the ref.
type LandedChange struct {
	RefUpdate string    `json:"ref_update"`
	Commit    string    `json:"commit"`
	PushedBy  string    `json:"pushed_by"`
	At        time.Time `json:"at"`
}

// ChangeStanding is the live standing of one delivered change.
type ChangeStanding struct {
	Attempt string `json:"attempt"`
	Intent  string `json:"intent"`
	Repo    string `json:"repo"`
	Ref     string `json:"ref"`
	// Landed is nil when no push to the ref ever carried the attempt's world.
	Landed *LandedChange `json:"landed,omitempty"`
	// Head is the world at the ref's tip, which standing is judged against.
	Head  specv1.WorldHash `json:"head"`
	State ChangeState      `json:"state"`
	// Unmet are the requirements the change fails at the point State was
	// judged: at the tip for stale, when it landed for unverified.
	Unmet []specv1.EvidenceKind `json:"unmet,omitempty"`
	// Invalidation is the first push that broke the evidence the change relied
	// on. It is nil when evidence lapsed on its own (expiry, or a correction)
	// and when the change was never verified.
	Invalidation *Invalidation `json:"invalidation,omitempty"`
	Pins         []PinStanding `json:"pins,omitempty"`
}

// ChangeStandingParams selects the change to judge.
type ChangeStandingParams struct {
	Attempt      string
	Repo         string
	Ref          string
	Requirements Requirements
	// Now is the time expiry is judged at; zero means the current time.
	Now time.Time
}

// ChangeStanding judges a delivered change against the tip of the ref it was
// pushed to (FR-4.10, FR-3.6).
//
// The change is the attempt's world. It landed on the first push to the ref
// that carried exactly that world, and the tip is the world of the latest push.
// A requirement is met by an independent passing record of its kind that
// counts: fresh or carried, using the same standing rules as merge decisions.
// The state is:
//
//   - unverified, if the change never landed or a requirement was not met when
//     it landed;
//   - verified, if every requirement is met at the tip and no pinned document
//     has changed;
//   - stale otherwise.
//
// A stale change names the first push after which its evidence no longer held,
// with that push's commit, pusher and time, and the path that changed.
func (s *Store) ChangeStanding(ctx context.Context, p ChangeStandingParams) (ChangeStanding, error) {
	if strings.TrimSpace(p.Attempt) == "" || strings.TrimSpace(p.Repo) == "" || strings.TrimSpace(p.Ref) == "" {
		return ChangeStanding{}, fmt.Errorf("%w: attempt, repo and ref are required", ErrInvalidParams)
	}
	now := p.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	attempt, err := s.GetAttempt(ctx, p.Attempt)
	if err != nil {
		return ChangeStanding{}, err
	}
	intent, err := s.GetIntentView(ctx, attempt.Intent)
	if err != nil {
		return ChangeStanding{}, err
	}
	updates, err := s.ListRefUpdates(ctx, p.Repo, p.Ref)
	if err != nil {
		return ChangeStanding{}, err
	}
	return s.reader().changeStanding(ctx, attempt, intent.ContextPins, updates, p.Repo, p.Ref, p.Requirements, now)
}

// changeStanding is ChangeStanding with its inputs already loaded, so judging
// every change on a ref reads the ref's history once.
func (s *standingReader) changeStanding(ctx context.Context, attempt specv1.Attempt, pins []specv1.ContextPin, updates []specv1.RefUpdate, repo, ref string, req Requirements, now time.Time) (ChangeStanding, error) {
	out := ChangeStanding{Attempt: attempt.ID, Intent: attempt.Intent, Repo: repo, Ref: ref, Head: attempt.World}
	landed := -1
	for i, u := range updates {
		if u.World == attempt.World {
			landed = i
			break
		}
	}
	if landed < 0 {
		out.State = ChangeUnverified
		out.Unmet = append(out.Unmet, req.Kinds...)
		return out, nil
	}
	out.Landed = &LandedChange{RefUpdate: updates[landed].ID, Commit: updates[landed].NewCommit, PushedBy: updates[landed].PushedBy, At: updates[landed].At}
	out.Head = updates[len(updates)-1].World

	records, err := s.ListEvidence(ctx, attempt.ID)
	if err != nil {
		return ChangeStanding{}, err
	}
	superseded := SupersededBy(records)

	// What held when the change landed.
	held := map[specv1.EvidenceKind][]specv1.Evidence{}
	for _, kind := range req.Kinds {
		hits, hitErr := s.countingEvidence(ctx, records, kind, attempt.World, out.Landed.At, superseded)
		if hitErr != nil {
			return ChangeStanding{}, hitErr
		}
		if len(hits) == 0 {
			out.Unmet = append(out.Unmet, kind)
			continue
		}
		held[kind] = hits
	}
	if len(out.Unmet) > 0 {
		out.State = ChangeUnverified
		return out, nil
	}

	// What holds at the tip.
	for _, kind := range req.Kinds {
		hits, hitErr := s.countingEvidence(ctx, records, kind, out.Head, now, superseded)
		if hitErr != nil {
			return ChangeStanding{}, hitErr
		}
		if len(hits) == 0 {
			out.Unmet = append(out.Unmet, kind)
		}
	}
	if len(out.Unmet) > 0 {
		if out.Invalidation, err = s.firstEvidenceInvalidation(ctx, updates, landed, req.Kinds, held); err != nil {
			return ChangeStanding{}, err
		}
	}

	if out.Pins, err = s.pinStandings(ctx, pins, updates, landed); err != nil {
		return ChangeStanding{}, err
	}
	pinsStale := false
	for _, pin := range out.Pins {
		pinsStale = pinsStale || pin.Status == PinChanged || pin.Status == PinMissing
	}
	if len(out.Unmet) == 0 && !pinsStale {
		out.State = ChangeVerified
	} else {
		out.State = ChangeStale
	}
	return out, nil
}

// standingReader judges standing with each world's manifest read from the
// store at most once: walking a ref's history compares every push with the
// one before it, so each manifest is otherwise read twice or more.
type standingReader struct {
	*Store
	manifests map[specv1.WorldHash]worlds.Manifest
	unknown   map[specv1.WorldHash]bool
}

func (s *Store) reader() *standingReader {
	return &standingReader{Store: s, manifests: map[specv1.WorldHash]worlds.Manifest{}, unknown: map[specv1.WorldHash]bool{}}
}

// WorldManifest is Store.WorldManifest, memoised. The returned manifest is
// shared and must not be modified.
func (s *standingReader) WorldManifest(ctx context.Context, world specv1.WorldHash) (worlds.Manifest, error) {
	if m, ok := s.manifests[world]; ok {
		return m, nil
	}
	if s.unknown[world] {
		return nil, fmt.Errorf("%w: %s", ErrUnknownWorld, world)
	}
	m, err := s.Store.WorldManifest(ctx, world)
	switch {
	case errors.Is(err, ErrUnknownWorld):
		s.unknown[world] = true
		return nil, err
	case err != nil:
		return nil, err
	}
	s.manifests[world] = m
	return m, nil
}

// DiffWorlds is Store.DiffWorlds over the memoised manifests.
func (s *standingReader) DiffWorlds(ctx context.Context, from, to specv1.WorldHash) (worlds.ChangeSet, error) {
	before, err := s.WorldManifest(ctx, from)
	if err != nil {
		return worlds.ChangeSet{}, err
	}
	after, err := s.WorldManifest(ctx, to)
	if err != nil {
		return worlds.ChangeSet{}, err
	}
	return worlds.DiffManifests(before, after), nil
}

// countingEvidence returns the independent passing records of kind that count
// (fresh or carried) against the world current at time now.
func (s *standingReader) countingEvidence(ctx context.Context, records []specv1.Evidence, kind specv1.EvidenceKind, current specv1.WorldHash, now time.Time, superseded map[string]string) ([]specv1.Evidence, error) {
	var out []specv1.Evidence
	for _, e := range records {
		if e.Kind != kind || !e.Independent || e.Outcome != specv1.EvidenceOutcomePass {
			continue
		}
		standing, err := s.standingAgainst(ctx, e, current, superseded[e.ID], now)
		if err != nil {
			return nil, err
		}
		if standing.Counts() {
			out = append(out, e)
		}
	}
	return out, nil
}

// standingAgainst classifies one record against an arbitrary current world.
// Evidence whose world cannot be compared (no stored manifest) is stale as a
// whole, which is the safe answer.
func (s *standingReader) standingAgainst(ctx context.Context, e specv1.Evidence, current specv1.WorldHash, supersededBy string, now time.Time) (Standing, error) {
	var changes []FileChange
	if e.World != current && supersededBy == "" && (e.ExpiresAt.IsZero() || !now.After(e.ExpiresAt)) {
		cs, err := s.DiffWorlds(ctx, e.World, current)
		if errors.Is(err, ErrUnknownWorld) {
			return StandingStale, nil
		}
		if err != nil {
			return "", err
		}
		changes = fileChanges(cs)
	}
	standing, _ := EvaluateStanding(StandingInput{Evidence: e, SupersededBy: supersededBy, Current: current, Changes: changes, Now: now})
	return standing, nil
}

func fileChanges(cs worlds.ChangeSet) []FileChange {
	out := make([]FileChange, 0, len(cs.Changes))
	for _, c := range cs.Changes {
		status := ChangeModified
		switch c.Kind {
		case worlds.Added:
			status = ChangeAdded
		case worlds.Deleted:
			status = ChangeDeleted
		}
		out = append(out, FileChange{Path: c.Path, Status: status, Before: c.Before, After: c.After})
	}
	return out
}

// firstEvidenceInvalidation walks the pushes after the one that delivered the
// change and returns the first after which some requirement has no supporting
// record left, which is the push that made the change stale. held are the
// records that supported each requirement when the change landed.
func (s *standingReader) firstEvidenceInvalidation(ctx context.Context, updates []specv1.RefUpdate, landed int, kinds []specv1.EvidenceKind, held map[specv1.EvidenceKind][]specv1.Evidence) (*Invalidation, error) {
	remaining := map[specv1.EvidenceKind]map[string]specv1.Evidence{}
	for kind, hits := range held {
		remaining[kind] = map[string]specv1.Evidence{}
		for _, e := range hits {
			remaining[kind][e.ID] = e
		}
	}
	for i := landed + 1; i < len(updates); i++ {
		u := updates[i]
		cs, err := s.DiffWorlds(ctx, updates[i-1].World, u.World)
		unknown := errors.Is(err, ErrUnknownWorld)
		if err != nil && !unknown {
			return nil, err
		}
		for _, kind := range kinds {
			var last *Invalidation
			for _, id := range sortedIDs(remaining[kind]) {
				e := remaining[kind][id]
				path, change, hit := breaks(e.Footprint, cs, unknown)
				if !hit {
					continue
				}
				delete(remaining[kind], id)
				last = &Invalidation{
					Cause: CauseEvidence, Path: path, Change: change, Evidence: e.ID,
					RefUpdate: u.ID, Commit: u.NewCommit, PushedBy: u.PushedBy, At: u.At,
				}
			}
			if last != nil && len(remaining[kind]) == 0 {
				return last, nil
			}
		}
	}
	return nil, nil
}

// breaks reports whether a push's changes invalidate evidence with the given
// footprint, and names the first changed path it depends on. An empty
// footprint depends on the whole world, so any change breaks it.
func breaks(footprint []string, cs worlds.ChangeSet, unknown bool) (path, change string, hit bool) {
	if unknown {
		return "", ReasonWorldChanged, true
	}
	if len(cs.Changes) == 0 {
		return "", "", false
	}
	if len(footprint) == 0 {
		return "", ReasonWorldChanged, true
	}
	for _, c := range fileChanges(cs) {
		if footprintMatches(footprint, c.Path) {
			return c.Path, c.Status, true
		}
	}
	return "", "", false
}

func sortedIDs(m map[string]specv1.Evidence) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// pinStandings compares each pinned document with the manifest at the ref's
// tip (FR-3.6). It reads stored manifests, never the working directory, so the
// answer is the same wherever it is asked. For a pin that has changed it also
// finds the first push, from the delivering one onward, that broke it; landed
// is the delivering push's index, or -1 for a change that was not delivered.
func (s *standingReader) pinStandings(ctx context.Context, pins []specv1.ContextPin, updates []specv1.RefUpdate, landed int) ([]PinStanding, error) {
	if len(pins) == 0 {
		return nil, nil
	}
	// A tip with no stored manifest (a push from before manifests were kept)
	// cannot be compared, so its pins are reported unchecked rather than guessed.
	head, err := s.WorldManifest(ctx, updates[len(updates)-1].World)
	unreadable := errors.Is(err, ErrUnknownWorld)
	if err != nil && !unreadable {
		return nil, err
	}
	out := make([]PinStanding, 0, len(pins))
	for _, pin := range pins {
		standing := PinStanding{Ref: pin.Ref, Kind: string(pin.Kind), Pinned: pin.Digest, Status: PinUnchecked}
		clean, isPath := repoPath(pin.Ref)
		if isPath && !unreadable {
			current, present := head[clean]
			switch {
			case !present:
				standing.Status = PinMissing
			case current == pin.Digest:
				standing.Status = PinMatch
				standing.Current = current
			default:
				standing.Status = PinChanged
				standing.Current = current
			}
		}
		if standing.Status == PinChanged || standing.Status == PinMissing {
			if standing.InvalidatedBy, err = s.firstPinInvalidation(ctx, pin, clean, updates, landed); err != nil {
				return nil, err
			}
		}
		out = append(out, standing)
	}
	return out, nil
}

// firstPinInvalidation finds the first push, from the one that delivered the
// change onward, after which the pinned document no longer has its digest.
// For a change that was never delivered (landed < 0) it is the first push
// after one where the document still matched; a document that never matched
// on the ref has no push to blame.
func (s *standingReader) firstPinInvalidation(ctx context.Context, pin specv1.ContextPin, clean string, updates []specv1.RefUpdate, landed int) (*Invalidation, error) {
	matched := landed >= 0
	for i := max(landed, 0); i < len(updates); i++ {
		manifest, err := s.WorldManifest(ctx, updates[i].World)
		if errors.Is(err, ErrUnknownWorld) {
			continue
		}
		if err != nil {
			return nil, err
		}
		digest, present := manifest[clean]
		if present && digest == pin.Digest {
			matched = true
			continue
		}
		if !matched {
			continue
		}
		change := ChangeModified
		if !present {
			change = ChangeDeleted
		}
		u := updates[i]
		return &Invalidation{
			Cause: CauseContextPin, Path: clean, Change: change, Pin: pin.Ref,
			RefUpdate: u.ID, Commit: u.NewCommit, PushedBy: u.PushedBy, At: u.At,
		}, nil
	}
	return nil, nil
}
