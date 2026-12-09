package policy_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/mindfire-test/meiosis/internal/policy"
)

func goodEvidence() policy.EvidenceFacts {
	return policy.EvidenceFacts{
		ID: "ev_1", Kind: "test-run", Producer: "prn_ci", Outcome: "pass",
		Independent: true, Standing: "fresh", Counts: true,
	}
}

func input(evidence ...policy.EvidenceFacts) policy.Input {
	return policy.Input{
		Attempt:      policy.AttemptFacts{ID: "att_1", Intent: "int_1", Author: "prn_agent"},
		Evidence:     evidence,
		ChangedPaths: []string{"src/a.go"},
	}
}

func builtin(t *testing.T) *policy.Builtin {
	t.Helper()
	b, err := policy.NewBuiltin(policy.DefaultRules())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func codes(r policy.Result) []string {
	out := make([]string, 0, len(r.Reasons))
	for _, reason := range r.Reasons {
		out = append(out, reason.Code)
	}
	return out
}

func TestBuiltinDecisions(t *testing.T) {
	selfProduced := goodEvidence()
	selfProduced.Independent = false
	stale := goodEvidence()
	stale.Standing, stale.Counts = "stale", false
	failing := goodEvidence()
	failing.Outcome = "fail"
	inconclusive := goodEvidence()
	inconclusive.Outcome = "inconclusive"

	withScope := input(goodEvidence())
	withScope.ScopeViolations = []string{"secrets/key.pem"}
	withSensitive := input(goodEvidence())
	withSensitive.SensitivePaths = []string{"auth/token.go"}
	both := input(failing)
	both.SensitivePaths = []string{"auth/token.go"}

	tests := []struct {
		name  string
		in    policy.Input
		want  policy.Decision
		codes []string
	}{
		{"independent passing test evidence merges", input(goodEvidence()), policy.DecisionMerge, []string{}},
		{"no evidence escalates", input(), policy.DecisionEscalate, []string{policy.ReasonMissingEvidence}},
		{"evidence by the author escalates", input(selfProduced), policy.DecisionEscalate, []string{policy.ReasonNotIndependent}},
		{"stale evidence does not count", input(stale), policy.DecisionEscalate, []string{policy.ReasonMissingEvidence}},
		{"failing evidence rejects", input(failing), policy.DecisionReject, []string{policy.ReasonEvidenceFailed, policy.ReasonMissingEvidence}},
		{"inconclusive evidence escalates", input(inconclusive), policy.DecisionEscalate, []string{policy.ReasonMissingEvidence}},
		{"a scope violation rejects", withScope, policy.DecisionReject, []string{policy.ReasonScopeViolation}},
		{"a sensitive path escalates", withSensitive, policy.DecisionEscalate, []string{policy.ReasonSensitivePath}},
		{"reject outranks escalate", both, policy.DecisionReject, []string{policy.ReasonEvidenceFailed, policy.ReasonMissingEvidence, policy.ReasonSensitivePath}},
	}
	b := builtin(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := b.Evaluate(context.Background(), tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if got.Decision != tt.want {
				t.Errorf("decision = %s, want %s (reasons %v)", got.Decision, tt.want, got.Reasons)
			}
			if !reflect.DeepEqual(codes(got), tt.codes) {
				t.Errorf("reason codes = %v, want %v", codes(got), tt.codes)
			}
		})
	}
}

func TestBuiltinIsDeterministic(t *testing.T) {
	in := input(goodEvidence())
	in.ScopeViolations = []string{"b.go", "a.go", "c.go"}
	in.SensitivePaths = []string{"z/", "y/"}
	b := builtin(t)
	first, err := b.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		again, evalErr := b.Evaluate(context.Background(), in)
		if evalErr != nil {
			t.Fatal(evalErr)
		}
		if !reflect.DeepEqual(first, again) {
			t.Fatalf("results differ between runs:\n%v\n%v", first, again)
		}
	}
	if first.Reasons[0].Path != "a.go" {
		t.Errorf("reasons are not sorted by path: %v", first.Reasons)
	}
}

func TestBuiltinDoesNotMutateItsInput(t *testing.T) {
	in := input(goodEvidence())
	in.ScopeViolations = []string{"b.go", "a.go"}
	if _, err := builtin(t).Evaluate(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if in.ScopeViolations[0] != "b.go" {
		t.Error("Evaluate reordered the caller's slice")
	}
}

func TestNewBuiltinRejectsBrokenRules(t *testing.T) {
	for name, rules := range map[string]policy.Rules{
		"no required kinds": {},
		"blank kind":        {RequiredKinds: []string{" "}},
		"kind with space":   {RequiredKinds: []string{"test run"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := policy.NewBuiltin(rules); err == nil {
				t.Fatal("broken rules were accepted")
			}
		})
	}
}

// stubEngine returns whatever it is told to, to exercise the fail-closed path.
type stubEngine struct {
	result policy.Result
	err    error
	panics bool
	block  bool
}

func (stubEngine) Ref() string { return "stub@v0" }

func (s stubEngine) Evaluate(ctx context.Context, _ policy.Input) (policy.Result, error) {
	switch {
	case s.panics:
		panic("boom")
	case s.block:
		<-ctx.Done()
		return policy.Result{}, ctx.Err()
	}
	return s.result, s.err
}

func TestEvaluateFailsClosed(t *testing.T) {
	merge := policy.Result{Decision: policy.DecisionMerge}
	tests := []struct {
		name   string
		engine policy.Engine
	}{
		{"nil engine", nil},
		{"engine error", stubEngine{result: merge, err: errors.New("compile failed")}},
		{"engine panic", stubEngine{panics: true}},
		{"unknown decision", stubEngine{result: policy.Result{Decision: "approve"}}},
		{"empty decision", stubEngine{}},
		{"timeout", stubEngine{block: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			got, err := policy.Evaluate(ctx, tt.engine, input(goodEvidence()))
			if !errors.Is(err, policy.ErrPolicyFailed) {
				t.Fatalf("error = %v, want ErrPolicyFailed", err)
			}
			if got.Decision != policy.DecisionEscalate {
				t.Fatalf("decision = %s, want escalate: a failure must never merge", got.Decision)
			}
			if !reflect.DeepEqual(codes(got), []string{policy.ReasonPolicyError}) {
				t.Errorf("reason codes = %v", codes(got))
			}
		})
	}
}

func TestEvaluatePassesThroughAGoodDecision(t *testing.T) {
	got, err := policy.Evaluate(context.Background(), builtin(t), input(goodEvidence()))
	if err != nil {
		t.Fatal(err)
	}
	if got.Decision != policy.DecisionMerge {
		t.Fatalf("decision = %s, want merge", got.Decision)
	}
}

func TestBuiltinRefIsStable(t *testing.T) {
	if got := builtin(t).Ref(); got != policy.BuiltinRef || got == "" {
		t.Fatalf("Ref = %q", got)
	}
}
