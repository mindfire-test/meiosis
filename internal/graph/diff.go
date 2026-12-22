package graph

import (
	"context"
	"fmt"
	"strings"
	"time"

	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/storage"
	"github.com/mindfire-test/meiosis/pkg/worlds"
)

// Change statuses.
const (
	ChangeAdded    = "added"
	ChangeModified = "modified"
	ChangeDeleted  = "deleted"
)

// FileChange is one path that differs between two states of a workspace.
type FileChange struct {
	Path   string `json:"path"`
	Status string `json:"status"`
	// Before and After are blob IDs, which are BLAKE3 digests of the content:
	// equal IDs mean equal content. Empty on the side where the file is absent.
	Before     string `json:"before,omitempty"`
	After      string `json:"after,omitempty"`
	BeforeSize int    `json:"before_size"`
	AfterSize  int    `json:"after_size"`
}

// Manifest returns every file in an attempt's current workspace: its base
// world's files with the workspace's changes applied. Values are blob IDs.
func (s *Store) Manifest(ctx context.Context, attemptID string) (map[string]string, error) {
	attempt, err := loadAttempt(ctx, s.backend, attemptID)
	if err != nil {
		return nil, fmt.Errorf("load attempt %q: %w", attemptID, err)
	}
	manifest, err := s.baseManifest(ctx, attempt)
	if err != nil {
		return nil, err
	}
	overlay, err := s.Workspace(ctx, attemptID)
	if err != nil {
		return nil, err
	}
	for path, blob := range overlay {
		if blob == "" {
			delete(manifest, path)
		} else {
			manifest[path] = blob
		}
	}
	return manifest, nil
}

// WorldFiles returns the files of a committed world: path to blob ID. It
// returns ErrUnknownWorld when no manifest is stored for the world.
func (s *Store) WorldFiles(ctx context.Context, world specv1.WorldHash) (map[string]string, error) {
	if world == EmptyWorld() {
		return map[string]string{}, nil
	}
	return loadManifest(ctx, s.backend, world)
}

// baseManifest returns a private copy of an attempt's base world's files.
func (s *Store) baseManifest(ctx context.Context, attempt specv1.Attempt) (map[string]string, error) {
	out := map[string]string{}
	if attempt.BaseWorld == EmptyWorld() {
		return out, nil
	}
	m, err := loadManifest(ctx, s.backend, attempt.BaseWorld)
	if err != nil {
		return nil, err
	}
	for k, v := range m {
		out[k] = v
	}
	return out, nil
}

// Changes lists what differs in an attempt's workspace: from its base world, or,
// when against names another attempt, from that attempt's workspace (what this
// attempt would change if it replaced the other). Sorted by path.
func (s *Store) Changes(ctx context.Context, attemptID, against string) ([]FileChange, error) {
	attempt, err := loadAttempt(ctx, s.backend, attemptID)
	if err != nil {
		return nil, fmt.Errorf("load attempt %q: %w", attemptID, err)
	}
	after, err := s.Manifest(ctx, attemptID)
	if err != nil {
		return nil, err
	}
	var before map[string]string
	if against == "" {
		before, err = s.baseManifest(ctx, attempt)
	} else {
		before, err = s.Manifest(ctx, against)
	}
	if err != nil {
		return nil, err
	}

	diff := worlds.DiffManifests(worlds.Manifest(before), worlds.Manifest(after))
	changes := make([]FileChange, 0, len(diff.Changes))
	for _, c := range diff.Changes {
		fc := FileChange{Path: c.Path, Before: c.Before, After: c.After}
		switch c.Kind {
		case worlds.Added:
			fc.Status = ChangeAdded
		case worlds.Modified:
			fc.Status = ChangeModified
		case worlds.Deleted:
			fc.Status = ChangeDeleted
		}
		changes = append(changes, fc)
	}
	for i := range changes {
		for _, side := range []struct {
			blob string
			size *int
		}{{changes[i].Before, &changes[i].BeforeSize}, {changes[i].After, &changes[i].AfterSize}} {
			if side.blob == "" {
				continue
			}
			content, bErr := s.backend.GetBlob(ctx, storage.BlobID(side.blob))
			if bErr != nil {
				return nil, fmt.Errorf("graph: read blob for %q: %w", changes[i].Path, bErr)
			}
			*side.size = len(content)
		}
	}
	return changes, nil
}

// Blob returns the content of a stored blob.
func (s *Store) Blob(ctx context.Context, id string) ([]byte, error) {
	return s.backend.GetBlob(ctx, storage.BlobID(id))
}

// ---- evidence queries (evidence.query) ---------------------------------------

// EvidenceFilter selects evidence. Zero fields match everything.
type EvidenceFilter struct {
	Attempt     string
	Intent      string
	Kind        string
	Outcome     string
	Producer    string
	World       string // a prefix of the world hash
	Independent *bool
	// Standing filters by standing: "counted" (fresh or carried), "fresh",
	// "carried", "stale", "expired" or "superseded"; empty matches all.
	Standing string
}

// EvidenceView is a piece of evidence as a query returns it.
type EvidenceView struct {
	EvidenceSummary
	Attempt  string `json:"attempt"`
	Intent   string `json:"intent"`
	Standing string `json:"standing"`
}

// QueryEvidence returns the evidence matching f, oldest first within each
// attempt, each with its current standing evaluated by StandingEngine.
func (s *Store) QueryEvidence(ctx context.Context, f EvidenceFilter) ([]EvidenceView, error) {
	return s.QueryEvidenceAt(ctx, f, time.Now().UTC())
}

// QueryEvidenceAt is QueryEvidence evaluated as of now.
func (s *Store) QueryEvidenceAt(ctx context.Context, f EvidenceFilter, now time.Time) ([]EvidenceView, error) {
	if err := ValidateStandingFilter(f.Standing); err != nil {
		return nil, err
	}
	attempts, err := s.ListAttempts(ctx, f.Intent)
	if err != nil {
		return nil, err
	}
	out := []EvidenceView{}
	for _, a := range attempts {
		if f.Attempt != "" && a.ID != f.Attempt {
			continue
		}
		report, rErr := BuildAttemptReportAt(ctx, s, a, now)
		if rErr != nil {
			return nil, rErr
		}
		for _, e := range report.Evidence {
			standing := string(e.Standing)
			if !matchesStandingFilter(f.Standing, e) {
				continue
			}
			switch {
			case f.Kind != "" && e.Kind != f.Kind,
				f.Outcome != "" && e.Outcome != f.Outcome,
				f.Producer != "" && e.Producer != f.Producer,
				f.World != "" && !strings.HasPrefix(e.World, f.World),
				f.Independent != nil && e.Independent != *f.Independent:
				continue
			}
			out = append(out, EvidenceView{EvidenceSummary: e, Attempt: a.ID, Intent: a.Intent, Standing: standing})
		}
	}
	return out, nil
}

// ValidateStandingFilter checks that filter is either empty or one of the
// supported standing filter values.
func ValidateStandingFilter(filter string) error {
	switch filter {
	case "", "counted", string(StandingFresh), string(StandingCarried), string(StandingStale), string(StandingExpired), string(StandingSuperseded):
		return nil
	default:
		return fmt.Errorf("%w: unknown standing filter %q (want counted, fresh, carried, stale, expired or superseded)", ErrInvalidParams, filter)
	}
}

func matchesStandingFilter(filter string, e EvidenceSummary) bool {
	switch filter {
	case "":
		return true
	case "counted":
		return e.Counted
	default:
		return string(e.Standing) == filter
	}
}
