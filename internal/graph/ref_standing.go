package graph

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

// RefStandingParams selects the ref to report on.
type RefStandingParams struct {
	Repo         string
	Ref          string
	Requirements Requirements
	// Now is the time expiry is judged at; zero means the current time.
	Now time.Time
}

// StaleDependent is an attempt that something on the ref has made stale: its
// delivered change no longer holds, or a document its intent pins has changed
// at the tip (FR-3.6).
type StaleDependent struct {
	Intent       string              `json:"intent"`
	IntentTitle  string              `json:"intent_title"`
	IntentStatus specv1.IntentStatus `json:"intent_status"`
	Attempt      string              `json:"attempt"`
	// Landed is true when the attempt's change reached the ref; false for an
	// attempt still in flight whose intent's pinned context changed under it.
	Landed bool `json:"landed"`
	// Cause is CauseEvidence or CauseContextPin; evidence wins when both apply.
	Cause string                `json:"cause"`
	Unmet []specv1.EvidenceKind `json:"unmet,omitempty"`
	// Invalidation is the first push that broke the change. It is nil when the
	// evidence lapsed on its own (expiry) or a pin never matched on this ref.
	Invalidation *Invalidation `json:"invalidation,omitempty"`
	Pins         []PinStanding `json:"pins,omitempty"`
}

// RefStanding is every change delivered to a ref, judged at its tip, plus the
// attempts and intents that are stale as a result.
type RefStanding struct {
	Repo string           `json:"repo"`
	Ref  string           `json:"ref"`
	Head specv1.WorldHash `json:"head"`
	// Changes are the delivered changes, in the order they landed.
	Changes []ChangeStanding `json:"changes"`
	// Stale are the attempts, delivered or not, that are stale.
	Stale []StaleDependent `json:"stale"`
	// StaleIntents are the intents those attempts implement, sorted.
	StaleIntents []string `json:"stale_intents"`
}

// RefStanding judges every change delivered to repo's ref against its tip and
// lists what is stale (FR-4.10, FR-3.6). Like ChangeStanding it is computed on
// read and stores nothing.
//
// Delivered changes are the attempts whose world some push to the ref carried.
// In-flight attempts (not delivered, not abandoned) are reported when their
// intent pins a document that has changed at the tip; only intents for this
// repository, or with a change delivered to the ref, are considered.
func (s *Store) RefStanding(ctx context.Context, p RefStandingParams) (RefStanding, error) {
	if strings.TrimSpace(p.Repo) == "" || strings.TrimSpace(p.Ref) == "" {
		return RefStanding{}, fmt.Errorf("%w: repo and ref are required", ErrInvalidParams)
	}
	now := p.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	out := RefStanding{Repo: p.Repo, Ref: p.Ref, Changes: []ChangeStanding{}, Stale: []StaleDependent{}, StaleIntents: []string{}}
	updates, err := s.ListRefUpdates(ctx, p.Repo, p.Ref)
	if err != nil {
		return RefStanding{}, err
	}
	if len(updates) == 0 {
		return out, nil
	}
	out.Head = updates[len(updates)-1].World

	attempts, err := s.ListAttempts(ctx, "")
	if err != nil {
		return RefStanding{}, err
	}
	byWorld := map[specv1.WorldHash][]specv1.Attempt{}
	for _, a := range attempts {
		if a.Status != specv1.AttemptStatusAbandoned {
			byWorld[a.World] = append(byWorld[a.World], a)
		}
	}
	intents := map[string]IntentView{}
	intentOf := func(id string) (IntentView, error) {
		if v, ok := intents[id]; ok {
			return v, nil
		}
		v, getErr := s.GetIntentView(ctx, id)
		if getErr != nil {
			return IntentView{}, getErr
		}
		intents[id] = v
		return v, nil
	}

	r := s.reader()
	delivered := map[string]bool{}
	deliveredIntent := map[string]bool{}
	for _, u := range updates {
		for _, a := range byWorld[u.World] {
			if delivered[a.ID] {
				continue
			}
			delivered[a.ID], deliveredIntent[a.Intent] = true, true
			intent, getErr := intentOf(a.Intent)
			if getErr != nil {
				return RefStanding{}, getErr
			}
			cs, csErr := r.changeStanding(ctx, a, intent.ContextPins, updates, p.Repo, p.Ref, p.Requirements, now)
			if csErr != nil {
				return RefStanding{}, csErr
			}
			out.Changes = append(out.Changes, cs)
			if cs.State == ChangeStale {
				out.Stale = append(out.Stale, staleFromChange(cs, intent))
			}
		}
	}

	for _, a := range attempts {
		if delivered[a.ID] || a.Status != specv1.AttemptStatusOpen {
			continue
		}
		intent, getErr := intentOf(a.Intent)
		if getErr != nil {
			return RefStanding{}, getErr
		}
		if len(intent.ContextPins) == 0 || (intent.Repo != p.Repo && !deliveredIntent[intent.ID]) {
			continue
		}
		pins, pinErr := r.pinStandings(ctx, intent.ContextPins, updates, -1)
		if pinErr != nil {
			return RefStanding{}, pinErr
		}
		if changed := changedPins(pins); len(changed) > 0 {
			out.Stale = append(out.Stale, StaleDependent{
				Intent: intent.ID, IntentTitle: intent.Title, IntentStatus: intent.CurrentStatus, Attempt: a.ID,
				Cause: CauseContextPin, Invalidation: changed[0].InvalidatedBy, Pins: changed,
			})
		}
	}

	seen := map[string]bool{}
	for _, d := range out.Stale {
		if !seen[d.Intent] {
			seen[d.Intent] = true
			out.StaleIntents = append(out.StaleIntents, d.Intent)
		}
	}
	sort.Strings(out.StaleIntents)
	return out, nil
}

var (
	// ErrNoRefUpdates is returned by RepoForRef when no push to the ref is
	// recorded.
	ErrNoRefUpdates = errors.New("graph: no pushes are recorded to the ref")
	// ErrAmbiguousRepo is returned by RepoForRef when pushes to the ref are
	// recorded for more than one repository.
	ErrAmbiguousRepo = errors.New("graph: pushes to the ref are recorded for several repositories")
)

// RepoForRef returns the repository whose pushes to ref are recorded, for
// callers that serve a single repository and do not name it. It fails with
// ErrNoRefUpdates when there are none and ErrAmbiguousRepo when there are
// several.
func (s *Store) RepoForRef(ctx context.Context, ref string) (string, error) {
	updates, err := s.ListRefUpdates(ctx, "", ref)
	if err != nil {
		return "", err
	}
	repos := map[string]bool{}
	for _, u := range updates {
		repos[u.Repo] = true
	}
	names := make([]string, 0, len(repos))
	for r := range repos {
		names = append(names, r)
	}
	sort.Strings(names)
	switch len(names) {
	case 0:
		return "", fmt.Errorf("%w: %s", ErrNoRefUpdates, ref)
	case 1:
		return names[0], nil
	}
	return "", fmt.Errorf("%w: %s (%s); name one", ErrAmbiguousRepo, ref, strings.Join(names, ", "))
}

func staleFromChange(cs ChangeStanding, intent IntentView) StaleDependent {
	d := StaleDependent{
		Intent: intent.ID, IntentTitle: intent.Title, IntentStatus: intent.CurrentStatus, Attempt: cs.Attempt,
		Landed: true, Unmet: cs.Unmet, Pins: changedPins(cs.Pins),
	}
	switch {
	case len(cs.Unmet) > 0:
		d.Cause, d.Invalidation = CauseEvidence, cs.Invalidation
	case len(d.Pins) > 0:
		d.Cause, d.Invalidation = CauseContextPin, d.Pins[0].InvalidatedBy
	}
	return d
}

func changedPins(pins []PinStanding) []PinStanding {
	var out []PinStanding
	for _, pin := range pins {
		if pin.Status == PinChanged || pin.Status == PinMissing {
			out = append(out, pin)
		}
	}
	return out
}
