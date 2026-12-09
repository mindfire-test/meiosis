// Package policy decides whether an attempt may merge.
//
// It is a pure decision layer: an Engine receives a plain Input document and
// returns a Result. It knows nothing of storage, HTTP or the object graph, so
// the same input always gives the same answer and the whole decision can be
// replayed from the document a verdict embeds (spec/v1/verdict.md, FR-5.8).
//
// The package is built to fail closed. A policy that cannot be built, cannot
// run, panics or runs out of time never yields "merge": Evaluate turns every
// such failure into an escalation to a human.
package policy

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Decision is the outcome of a policy evaluation. The values match the
// decisions a Verdict records.
type Decision string

// The decisions a policy can reach.
const (
	// DecisionMerge: every rule is satisfied.
	DecisionMerge Decision = "merge"
	// DecisionReject: the change breaks a rule that a human may not waive,
	// such as a write outside its intent's scope.
	DecisionReject Decision = "reject"
	// DecisionEscalate: the policy cannot approve on its own; a human must
	// decide.
	DecisionEscalate Decision = "escalate"
)

// Reason codes. Each is a stable machine-readable name for one rule outcome.
const (
	ReasonScopeViolation  = "scope_violation"
	ReasonSensitivePath   = "sensitive_path"
	ReasonMissingEvidence = "missing_evidence"
	ReasonEvidenceFailed  = "evidence_failed"
	ReasonNotIndependent  = "evidence_not_independent"
	ReasonPolicyError     = "policy_error"
)

// DefaultTimeout bounds one evaluation when the caller sets no deadline of its
// own. Policies are meant to run in milliseconds; this is the backstop.
const DefaultTimeout = 2 * time.Second

// Input is the canonical document a policy evaluates. It is plain data: no
// store handles, no clock, no identities beyond strings. Whoever builds it
// resolves standing and independence first, so the policy stays deterministic.
type Input struct {
	Attempt AttemptFacts `json:"attempt"`
	// Evidence lists every evidence record for the attempt, including records
	// that no longer count, so a verdict shows what was ignored and why.
	Evidence []EvidenceFacts `json:"evidence"`
	// ChangedPaths are the files the attempt changed against its base world.
	ChangedPaths []string `json:"changed_paths"`
	// SensitivePaths are the changed paths that touch a protected area.
	SensitivePaths []string `json:"sensitive_paths"`
	// ScopeViolations are the changed paths that fell outside the intent's
	// scope.
	ScopeViolations []string `json:"scope_violations"`
}

// AttemptFacts identifies the attempt being judged.
type AttemptFacts struct {
	ID     string `json:"id"`
	Intent string `json:"intent"`
	Author string `json:"author"`
}

// EvidenceFacts is one evidence record as the policy sees it.
type EvidenceFacts struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Producer    string `json:"producer"`
	Outcome     string `json:"outcome"`
	Independent bool   `json:"independent"`
	// Standing is the record's standing against the current world (fresh,
	// carried, stale, expired or superseded), kept for the audit trail.
	Standing string `json:"standing"`
	// Counts is true only for fresh or carried evidence. A policy must ignore
	// evidence that does not count.
	Counts bool `json:"counts"`
}

// Reason explains one rule outcome. Path or Evidence names what it is about.
type Reason struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Path     string `json:"path,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// Result is a policy's decision and the reasons behind it.
type Result struct {
	Decision Decision `json:"decision"`
	// Reasons is empty only for a merge. It is ordered deterministically.
	Reasons []Reason `json:"reasons"`
}

// Engine evaluates a policy. Implementations must be deterministic and free of
// side effects: the same Input gives the same Result.
type Engine interface {
	// Ref names the policy and its version or content digest. It is recorded
	// in the verdict as policy_ref.
	Ref() string
	// Evaluate decides one Input. It should honour ctx cancellation.
	Evaluate(ctx context.Context, in Input) (Result, error)
}

// ErrPolicyFailed wraps every failure to reach a decision: a policy that does
// not build, returns an error, panics or times out.
var ErrPolicyFailed = errors.New("policy: evaluation failed")

// Evaluate runs engine on in and never lets a failure approve a change.
//
// If the engine is nil, returns an error, panics, returns an unknown
// decision, or does not finish before ctx is done (or DefaultTimeout, if ctx
// has no deadline), Evaluate returns an escalation carrying the reason, along
// with an error that wraps ErrPolicyFailed. Callers record the escalation and
// log the error; they never treat the failure as a pass.
func Evaluate(ctx context.Context, engine Engine, in Input) (Result, error) {
	if engine == nil {
		return failClosed(errors.New("no policy engine"))
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultTimeout)
		defer cancel()
	}

	type outcome struct {
		result Result
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- outcome{err: fmt.Errorf("policy panicked: %v", r)}
			}
		}()
		result, err := engine.Evaluate(ctx, in)
		done <- outcome{result: result, err: err}
	}()

	select {
	case o := <-done:
		if o.err != nil {
			return failClosed(o.err)
		}
		if !validDecision(o.result.Decision) {
			return failClosed(fmt.Errorf("policy returned unknown decision %q", o.result.Decision))
		}
		return o.result, nil
	case <-ctx.Done():
		return failClosed(fmt.Errorf("policy did not finish: %w", ctx.Err()))
	}
}

func validDecision(d Decision) bool {
	return d == DecisionMerge || d == DecisionReject || d == DecisionEscalate
}

func failClosed(cause error) (Result, error) {
	return Result{
		Decision: DecisionEscalate,
		Reasons: []Reason{{
			Code:    ReasonPolicyError,
			Message: "the policy could not be evaluated, so a human must decide: " + cause.Error(),
		}},
	}, fmt.Errorf("%w: %w", ErrPolicyFailed, cause)
}
