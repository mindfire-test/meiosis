package graph

import (
	"context"
	"errors"
	"time"

	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/storage"
)

// EvidenceSummary is one evidence record as shown in an attempt report.
type EvidenceSummary struct {
	ID          string           `json:"id"`
	Kind        string           `json:"kind"`
	Outcome     string           `json:"outcome"`
	Producer    string           `json:"producer"`
	Independent bool             `json:"independent"`
	World       string           `json:"world"`
	Footprint   []string         `json:"footprint,omitempty"`
	ExpiresAt   *time.Time       `json:"expires_at,omitempty"`
	Standing    Standing         `json:"standing"`
	Reasons     []StandingReason `json:"reasons,omitempty"`
	// Fresh is true when the evidence was produced against the attempt's
	// current world (and is neither expired nor superseded).
	Fresh bool `json:"fresh"`
	// Carried is true when the world moved since the evidence was produced,
	// its footprint was unaffected, and it has neither expired nor been
	// superseded.
	Carried bool `json:"carried,omitempty"`
	// SupersededBy is the record that corrected this one, if any (FR-4.12).
	SupersededBy string `json:"superseded_by,omitempty"`
	// Counted is true only for evidence that may satisfy a policy: fresh or
	// carried (neither stale, expired, nor superseded).
	Counted bool `json:"counted"`
}

// AttemptReport is the human- and agent-readable state of an attempt: what it
// is, what its workspace holds, who produced it and what has been verified.
type AttemptReport struct {
	Attempt     specv1.Attempt      `json:"attempt"`
	Committed   bool                `json:"committed"`
	Attestation *specv1.Attestation `json:"attestation,omitempty"`
	Written     []string            `json:"workspace_files"`
	Deleted     []string            `json:"workspace_deletions"`
	Evidence    []EvidenceSummary   `json:"evidence"`
}

// BuildAttemptReport assembles the report for attempt as of the current time.
func BuildAttemptReport(ctx context.Context, s *Store, attempt specv1.Attempt) (AttemptReport, error) {
	return BuildAttemptReportAt(ctx, s, attempt, time.Now().UTC())
}

// BuildAttemptReportAt assembles the report for attempt as of now, evaluating
// every evidence record's standing against attempt.World.
func BuildAttemptReportAt(ctx context.Context, s *Store, attempt specv1.Attempt, now time.Time) (AttemptReport, error) {
	report := AttemptReport{
		Attempt:   attempt,
		Committed: attempt.World != attempt.BaseWorld,
		Written:   []string{},
		Deleted:   []string{},
		Evidence:  []EvidenceSummary{},
	}

	attestation, err := s.GetAttestation(ctx, attempt.ID, attempt.World)
	switch {
	case err == nil:
		report.Attestation = &attestation
		report.Committed = true
	case !errors.Is(err, storage.ErrNotFound):
		return AttemptReport{}, err
	}

	written, deleted, err := s.WorkspaceFiles(ctx, attempt.ID)
	if err != nil {
		return AttemptReport{}, err
	}
	if written != nil {
		report.Written = written
	}
	if deleted != nil {
		report.Deleted = deleted
	}

	evidence, err := s.ListEvidence(ctx, attempt.ID)
	if err != nil {
		return AttemptReport{}, err
	}
	assessments, err := s.StandingEngine().EvaluateAllAt(ctx, evidence, attempt.World, now)
	if err != nil {
		return AttemptReport{}, err
	}
	for _, a := range assessments {
		e := a.Evidence
		var expiresAt *time.Time
		if !e.ExpiresAt.IsZero() {
			t := e.ExpiresAt
			expiresAt = &t
		}
		report.Evidence = append(report.Evidence, EvidenceSummary{
			ID:           e.ID,
			Kind:         string(e.Kind),
			Outcome:      string(e.Outcome),
			Producer:     e.Producer,
			Independent:  e.Independent,
			World:        e.World.String(),
			Footprint:    e.Footprint,
			ExpiresAt:    expiresAt,
			Standing:     a.Standing,
			Reasons:      a.Reasons,
			Fresh:        a.Standing == StandingFresh,
			Carried:      a.Standing == StandingCarried,
			SupersededBy: a.SupersededBy,
			Counted:      a.Standing.Counts(),
		})
	}
	return report, nil
}
