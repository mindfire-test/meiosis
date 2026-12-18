package policy

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// BuiltinRef names the built-in policy and its version. Change the version
// whenever a rule changes, so a verdict says which rules judged it.
const BuiltinRef = "builtin/default@v1"

// Rules configures the built-in policy.
type Rules struct {
	// RequiredKinds lists the evidence kinds that must each have at least one
	// passing, independent record that still counts. It must not be empty: a
	// policy that requires nothing would approve everything.
	RequiredKinds []string
}

// DefaultRules is the conservative default: independent test evidence.
func DefaultRules() Rules {
	return Rules{RequiredKinds: []string{"test-run"}}
}

// Builtin is the default policy. It is deterministic and has no side effects.
//
// Rules, in order of severity:
//
//  1. A path outside the intent's scope rejects the change.
//  2. Failing evidence that still counts rejects the change.
//  3. A required kind with no passing, independent, counting record escalates.
//  4. A change touching a sensitive path escalates.
//  5. Otherwise the change merges.
//
// Reject beats escalate beats merge; every rule that applies is reported.
type Builtin struct {
	required []string
}

// NewBuiltin returns the built-in policy for rules, or an error if the rules
// are unusable. Callers treat that error as a broken policy and escalate.
func NewBuiltin(rules Rules) (*Builtin, error) {
	if len(rules.RequiredKinds) == 0 {
		return nil, errors.New("policy: rules require no evidence kinds, which would approve every change")
	}
	seen := make(map[string]bool, len(rules.RequiredKinds))
	required := make([]string, 0, len(rules.RequiredKinds))
	for _, kind := range rules.RequiredKinds {
		if strings.TrimSpace(kind) == "" || strings.ContainsAny(kind, " \t\r\n") {
			return nil, fmt.Errorf("policy: invalid required evidence kind %q", kind)
		}
		if !seen[kind] {
			seen[kind] = true
			required = append(required, kind)
		}
	}
	sort.Strings(required)
	return &Builtin{required: required}, nil
}

// Ref implements Engine.
func (*Builtin) Ref() string { return BuiltinRef }

// Evaluate implements Engine.
func (b *Builtin) Evaluate(ctx context.Context, in Input) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	var reject, escalate []Reason

	for _, path := range sortedCopy(in.ScopeViolations) {
		reject = append(reject, Reason{
			Code:    ReasonScopeViolation,
			Message: "the change writes outside the intent's scope",
			Path:    path,
		})
	}

	evidence := append([]EvidenceFacts(nil), in.Evidence...)
	sort.Slice(evidence, func(i, j int) bool { return evidence[i].ID < evidence[j].ID })

	for _, e := range evidence {
		if e.Counts && e.Outcome == "fail" {
			reject = append(reject, Reason{
				Code:     ReasonEvidenceFailed,
				Message:  e.Kind + " evidence reports a failure",
				Evidence: e.ID,
			})
		}
	}

	for _, kind := range b.required {
		escalate = append(escalate, b.missing(kind, evidence)...)
	}

	for _, path := range sortedCopy(in.SensitivePaths) {
		escalate = append(escalate, Reason{
			Code:    ReasonSensitivePath,
			Message: "the change touches a sensitive path and needs a human decision",
			Path:    path,
		})
	}

	switch {
	case len(reject) > 0:
		return Result{Decision: DecisionReject, Reasons: append(reject, escalate...)}, nil
	case len(escalate) > 0:
		return Result{Decision: DecisionEscalate, Reasons: escalate}, nil
	default:
		return Result{Decision: DecisionMerge, Reasons: []Reason{}}, nil
	}
}

// missing returns why no record satisfies a required kind, or nothing if one
// does. A record satisfies the kind only if it passes, counts and is
// independent of the author.
func (*Builtin) missing(kind string, evidence []EvidenceFacts) []Reason {
	var notIndependent int
	for _, e := range evidence {
		if e.Kind != kind || !e.Counts {
			continue
		}
		if e.Outcome != "pass" {
			continue
		}
		if e.Independent {
			return nil
		}
		notIndependent++
	}
	switch {
	case notIndependent > 0:
		return []Reason{{
			Code:    ReasonNotIndependent,
			Message: kind + " evidence passes but was produced by the author, so it does not count as independent",
		}}
	default:
		return []Reason{{
			Code:    ReasonMissingEvidence,
			Message: fmt.Sprintf("no passing, independent, current %s evidence", kind),
		}}
	}
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
