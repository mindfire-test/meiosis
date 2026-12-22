package graph

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/mindfire-test/meiosis/internal/policy"
	"github.com/mindfire-test/meiosis/pkg/crypto"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/storage"
	"github.com/mindfire-test/meiosis/pkg/worlds"
)

var (
	// ErrReviewerNotHuman is returned when an agent tries to record a review.
	ErrReviewerNotHuman = errors.New("graph: only a human may review")
	// ErrReviewerIsAuthor is returned when the attempt's author tries to review it.
	ErrReviewerIsAuthor = errors.New("graph: the attempt's author may not review it")
	// ErrNotEscalated is returned when a review is offered for an attempt whose
	// latest policy verdict is not escalate. A human may approve an escalate,
	// but may not override a reject (docs/plan-m2.md §Phase 4).
	ErrNotEscalated = errors.New("graph: only an escalated attempt may be reviewed")
	// ErrVerdictSignature is returned when a stored or presented verdict's
	// signature does not verify.
	ErrVerdictSignature = errors.New("graph: verdict signature invalid")
	// ErrNoVerdict is returned when an attempt has no verdict yet.
	ErrNoVerdict = errors.New("graph: no verdict for attempt")
)

// PolicyPrincipal is the DecidedBy identity recorded on automated verdicts.
const PolicyPrincipal = "agent:policy"

// HumanReviewPolicyRef names a human review decision in a verdict's PolicyRef.
const HumanReviewPolicyRef = "review/human@v1"

// EvidenceStanding is one evidence record with its standing against an attempt's
// current world. Standing is computed on read and never stored.
type EvidenceStanding struct {
	Evidence specv1.Evidence  `json:"evidence"`
	Standing Standing         `json:"standing"`
	Reasons  []StandingReason `json:"reasons,omitempty"`
}

// Counts reports whether this evidence may satisfy a policy.
func (e EvidenceStanding) Counts() bool { return e.Standing.Counts() }

// MergeWhy is everything mei merge why and merge_why need to show: the latest
// verdict, the policy input that produced it, and each evidence record with
// its standing.
type MergeWhy struct {
	Attempt  string             `json:"attempt"`
	Verdict  *specv1.Verdict    `json:"verdict,omitempty"`
	Evidence []EvidenceStanding `json:"evidence"`
	PolicyIn json.RawMessage    `json:"policy_in,omitempty"`
}

// EvaluateMergeParams describes a policy evaluation of an attempt.
type EvaluateMergeParams struct {
	Attempt string
	// DecidedBy is the principal recorded on the verdict. Empty means
	// PolicyPrincipal.
	DecidedBy string
	// SensitivePatterns match changed paths that need a human decision. Empty
	// means none are sensitive.
	SensitivePatterns []string
	// Engine is the policy to run. Nil means the built-in default rules.
	Engine policy.Engine
}

// ReviewParams describes a human approve or reject of an escalated attempt.
type ReviewParams struct {
	Attempt   string
	Reviewer  string // must be a human: principal, and not the attempt author
	Approve   bool
	Rationale string
}

// SignVerdict signs v with key and returns the signed copy. The signature
// covers the unsigned canonical JSON (RFC 8785), matching every other signed
// object in the graph.
func SignVerdict(v specv1.Verdict, key ed25519.PrivateKey) (specv1.Verdict, error) {
	v.Signature = ""
	sig, err := crypto.Sign(v, key)
	if err != nil {
		return specv1.Verdict{}, fmt.Errorf("graph: sign verdict: %w", err)
	}
	v.Signature = sig
	if err = v.Validate(); err != nil {
		return specv1.Verdict{}, fmt.Errorf("%w: %w", ErrInvalidParams, err)
	}
	return v, nil
}

// VerifyVerdict reports whether v's signature is valid for pub.
func VerifyVerdict(v specv1.Verdict, pub ed25519.PublicKey) error {
	if err := v.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidParams, err)
	}
	ok, err := crypto.Verify(v, v.Signature, pub)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrVerdictSignature, err)
	}
	if !ok {
		return ErrVerdictSignature
	}
	return nil
}

// StandingFor returns every evidence record for attemptID with its standing
// against the attempt's current world. Reasons are set only for stale records.
func (s *Store) StandingFor(ctx context.Context, attemptID string) ([]EvidenceStanding, error) {
	attempt, err := loadAttempt(ctx, s.backend, attemptID)
	if err != nil {
		return nil, err
	}
	records, err := s.ListEvidence(ctx, attemptID)
	if err != nil {
		return nil, err
	}
	superseded := SupersededBy(records)
	now := time.Now().UTC()
	out := make([]EvidenceStanding, 0, len(records))
	for _, e := range records {
		standing, reasons, standErr := s.standingOf(ctx, e, attempt.World, superseded[e.ID], now)
		if standErr != nil {
			return nil, standErr
		}
		out = append(out, EvidenceStanding{Evidence: e, Standing: standing, Reasons: reasons})
	}
	return out, nil
}

func (s *Store) standingOf(ctx context.Context, e specv1.Evidence, current specv1.WorldHash, supersededBy string, now time.Time) (Standing, []StandingReason, error) {
	// Superseded and expired win without a world diff. Fresh is the same
	// world. Anything else needs the ChangeSet; a missing evidence world
	// cannot be carried, so it goes stale as a whole-world change.
	switch {
	case supersededBy != "":
		return StandingSuperseded, nil, nil
	case !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt):
		return StandingExpired, nil, nil
	case e.World == current:
		return StandingFresh, nil, nil
	}

	cs, err := s.DiffWorlds(ctx, e.World, current)
	if errors.Is(err, ErrUnknownWorld) {
		return StandingStale, []StandingReason{{Change: ReasonWorldChanged}}, nil
	}
	if err != nil {
		return "", nil, err
	}
	standing, reasons := EvaluateStanding(StandingInput{
		Evidence: e, Current: current, Changes: fileChangesFrom(cs), Now: now,
	})
	return standing, reasons, nil
}

func fileChangesFrom(cs worlds.ChangeSet) []FileChange {
	out := make([]FileChange, 0, len(cs.Changes))
	for _, c := range cs.Changes {
		out = append(out, FileChange{
			Path: c.Path, Status: string(c.Kind), Before: c.Before, After: c.After,
		})
	}
	return out
}

// EvaluateMerge runs the policy against the attempt, signs the resulting
// verdict and stores it. Failures of the policy itself produce an escalate
// verdict (fail-closed), which is still stored.
func (s *Store) EvaluateMerge(ctx context.Context, p EvaluateMergeParams, key ed25519.PrivateKey) (specv1.Verdict, error) {
	if strings.TrimSpace(p.Attempt) == "" {
		return specv1.Verdict{}, fmt.Errorf("%w: attempt is required", ErrInvalidParams)
	}
	decidedBy := p.DecidedBy
	if decidedBy == "" {
		decidedBy = PolicyPrincipal
	}
	if !strings.HasPrefix(decidedBy, "agent:") && !strings.HasPrefix(decidedBy, "human:") {
		return specv1.Verdict{}, fmt.Errorf("%w: decided_by %q is not a principal", ErrInvalidParams, decidedBy)
	}

	attempt, err := loadAttempt(ctx, s.backend, p.Attempt)
	if err != nil {
		return specv1.Verdict{}, err
	}
	standing, err := s.StandingFor(ctx, p.Attempt)
	if err != nil {
		return specv1.Verdict{}, err
	}
	changed, err := s.changedPaths(ctx, attempt)
	if err != nil {
		return specv1.Verdict{}, err
	}
	sensitive := matchSensitive(changed, p.SensitivePatterns)
	scopePaths := make([]string, 0, len(attempt.ScopeViolations))
	for _, v := range attempt.ScopeViolations {
		scopePaths = append(scopePaths, v.Path)
	}
	sort.Strings(scopePaths)

	in := policy.Input{
		Attempt: policy.AttemptFacts{
			ID: attempt.ID, Intent: attempt.Intent, Author: attempt.Author,
		},
		ChangedPaths:    append([]string(nil), changed...),
		SensitivePaths:  sensitive,
		ScopeViolations: scopePaths,
		Evidence:        make([]policy.EvidenceFacts, 0, len(standing)),
	}
	for _, e := range standing {
		in.Evidence = append(in.Evidence, policy.EvidenceFacts{
			ID: e.Evidence.ID, Kind: string(e.Evidence.Kind), Producer: e.Evidence.Producer,
			Outcome: string(e.Evidence.Outcome), Independent: e.Evidence.Independent,
			Standing: string(e.Standing), Counts: e.Counts(),
		})
	}

	engine := p.Engine
	if engine == nil {
		engine, err = policy.NewBuiltin(policy.DefaultRules())
		if err != nil {
			return specv1.Verdict{}, fmt.Errorf("%w: %w", policy.ErrPolicyFailed, err)
		}
	}

	result, evalErr := policy.Evaluate(ctx, engine, in)
	// evalErr is non-nil on fail-closed escalation; the Result is still the
	// decision to record. Callers see the stored escalate verdict.
	_ = evalErr

	policyIn, err := json.Marshal(in)
	if err != nil {
		return specv1.Verdict{}, fmt.Errorf("graph: encode policy input: %w", err)
	}
	world := attempt.World
	verdict := specv1.Verdict{
		Attempt:   attempt.ID,
		World:     &world,
		Decision:  specv1.VerdictDecision(result.Decision),
		DecidedBy: decidedBy,
		PolicyRef: engine.Ref(),
		PolicyIn:  policyIn,
		Risk: specv1.Risk{
			BlastRadius:     0, // M3 computes reachability; recorded as not computed
			SensitivePaths:  sensitive,
			IncidentDensity: 0,
		},
		Rationale: rationaleFrom(result),
		DecidedAt: time.Now().UTC(),
	}
	return s.putVerdict(ctx, verdict, key)
}

// ReviewVerdict records a human approve or reject for an escalated attempt.
// Agents, the attempt's author, and attempts whose latest verdict is not
// escalate are refused.
func (s *Store) ReviewVerdict(ctx context.Context, p ReviewParams, key ed25519.PrivateKey) (specv1.Verdict, error) {
	if strings.TrimSpace(p.Attempt) == "" || strings.TrimSpace(p.Rationale) == "" {
		return specv1.Verdict{}, fmt.Errorf("%w: attempt and rationale are required", ErrInvalidParams)
	}
	if !strings.HasPrefix(p.Reviewer, "human:") {
		return specv1.Verdict{}, ErrReviewerNotHuman
	}

	attempt, err := loadAttempt(ctx, s.backend, p.Attempt)
	if err != nil {
		return specv1.Verdict{}, err
	}
	if p.Reviewer == attempt.Author {
		return specv1.Verdict{}, ErrReviewerIsAuthor
	}

	latest, err := s.LatestVerdict(ctx, p.Attempt)
	if err != nil {
		return specv1.Verdict{}, err
	}
	if latest.Decision != specv1.VerdictDecisionEscalate {
		return specv1.Verdict{}, fmt.Errorf("%w: latest decision is %s", ErrNotEscalated, latest.Decision)
	}
	if latest.World == nil || *latest.World != attempt.World {
		return specv1.Verdict{}, fmt.Errorf("%w: the escalation was not decided on the attempt's current world %s; request a merge again", ErrNotEscalated, attempt.World.Short())
	}

	decision := specv1.VerdictDecisionReject
	if p.Approve {
		decision = specv1.VerdictDecisionMerge
	}
	policyIn, err := json.Marshal(map[string]any{
		"prior_decision": latest.Decision,
		"prior_ref":      latest.PolicyRef,
		"rationale":      p.Rationale,
		"approve":        p.Approve,
	})
	if err != nil {
		return specv1.Verdict{}, fmt.Errorf("graph: encode review input: %w", err)
	}
	world := attempt.World
	verdict := specv1.Verdict{
		Attempt:   attempt.ID,
		World:     &world,
		Decision:  decision,
		DecidedBy: p.Reviewer,
		PolicyRef: HumanReviewPolicyRef,
		PolicyIn:  policyIn,
		Risk:      latest.Risk,
		Rationale: p.Rationale,
		DecidedAt: time.Now().UTC(),
	}
	return s.putVerdict(ctx, verdict, key)
}

// LatestVerdict returns the newest verdict for an attempt. Newest means the
// latest DecidedAt, with Signature as a tie-break so the choice is stable.
func (s *Store) LatestVerdict(ctx context.Context, attemptID string) (specv1.Verdict, error) {
	all, err := s.ListVerdicts(ctx, attemptID)
	if err != nil {
		return specv1.Verdict{}, err
	}
	if len(all) == 0 {
		return specv1.Verdict{}, ErrNoVerdict
	}
	return all[len(all)-1], nil
}

// ListVerdicts returns every verdict for an attempt, oldest first.
func (s *Store) ListVerdicts(ctx context.Context, attemptID string) ([]specv1.Verdict, error) {
	records, err := s.backend.List(ctx, storage.KindVerdict)
	if err != nil {
		return nil, fmt.Errorf("graph: list verdicts: %w", err)
	}
	var out []specv1.Verdict
	for key, data := range records {
		var v specv1.Verdict
		if err := json.Unmarshal(data, &v); err != nil {
			return nil, fmt.Errorf("graph: decode verdict %q: %w", key, err)
		}
		if attemptID == "" || v.Attempt == attemptID {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].DecidedAt.Equal(out[j].DecidedAt) {
			return out[i].DecidedAt.Before(out[j].DecidedAt)
		}
		return out[i].Signature < out[j].Signature
	})
	return out, nil
}

// MergeWhyFor returns the latest verdict and evidence standing for an attempt.
// An attempt with no verdict still returns evidence standing; Verdict is nil.
func (s *Store) MergeWhyFor(ctx context.Context, attemptID string) (MergeWhy, error) {
	standing, err := s.StandingFor(ctx, attemptID)
	if err != nil {
		return MergeWhy{}, err
	}
	why := MergeWhy{Attempt: attemptID, Evidence: standing}
	v, err := s.LatestVerdict(ctx, attemptID)
	if errors.Is(err, ErrNoVerdict) {
		return why, nil
	}
	if err != nil {
		return MergeWhy{}, err
	}
	why.Verdict = &v
	why.PolicyIn = v.PolicyIn
	return why, nil
}

func (s *Store) putVerdict(ctx context.Context, verdict specv1.Verdict, key ed25519.PrivateKey) (specv1.Verdict, error) {
	signed, err := SignVerdict(verdict, key)
	if err != nil {
		return specv1.Verdict{}, err
	}
	id, err := specv1.NewContentID("vrd_", signed)
	if err != nil {
		return specv1.Verdict{}, fmt.Errorf("graph: generate verdict id: %w", err)
	}
	data, err := specv1.Canonicalize(signed)
	if err != nil {
		return specv1.Verdict{}, fmt.Errorf("graph: encode verdict: %w", err)
	}
	if err = s.backend.Transaction(ctx, func(tx storage.Tx) error {
		return putImmutable(ctx, tx, storage.KindVerdict, id, data)
	}); err != nil {
		return specv1.Verdict{}, err
	}
	return signed, nil
}

func (s *Store) changedPaths(ctx context.Context, attempt specv1.Attempt) ([]string, error) {
	cs, err := s.DiffWorlds(ctx, attempt.BaseWorld, attempt.World)
	if err != nil {
		return nil, err
	}
	// An uncommitted attempt has World == BaseWorld; surface the workspace
	// overlay so policy still sees the files being proposed.
	if cs.IsEmpty() && attempt.World == attempt.BaseWorld {
		written, deleted, wErr := s.WorkspaceFiles(ctx, attempt.ID)
		if wErr != nil {
			return nil, wErr
		}
		paths := append(append([]string{}, written...), deleted...)
		sort.Strings(paths)
		return paths, nil
	}
	paths := make([]string, 0, len(cs.Changes))
	for _, c := range cs.Changes {
		paths = append(paths, c.Path)
	}
	return paths, nil
}

func matchSensitive(paths, patterns []string) []string {
	if len(patterns) == 0 || len(paths) == 0 {
		return []string{}
	}
	var out []string
	for _, path := range paths {
		for _, pat := range patterns {
			ok, err := doublestar.Match(pat, path)
			if err == nil && ok {
				out = append(out, path)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func rationaleFrom(result policy.Result) string {
	if result.Decision == policy.DecisionMerge {
		return "policy approved the change"
	}
	if len(result.Reasons) == 0 {
		return string(result.Decision)
	}
	parts := make([]string, 0, len(result.Reasons))
	for _, r := range result.Reasons {
		parts = append(parts, r.Message)
	}
	return strings.Join(parts, "; ")
}
