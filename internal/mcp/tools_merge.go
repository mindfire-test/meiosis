package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/mindfire-test/meiosis/internal/graph"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

// mergeTools returns the merge_* and review_* tools for issue #74.
func mergeTools() map[string]tool {
	return map[string]tool{
		"merge_request": {
			description: "Evaluate the merge policy for an attempt, sign the resulting verdict and store it. A broken or missing policy escalates to a human instead of approving.",
			inputSchema: toolInputSchema(`{
				"type": "object",
				"properties": {
					"attempt": {"type": "string", "description": "attempt ID to evaluate"},
					` + mcpCapabilityTokenProperty + `
				},
				"required": ["attempt", "capability_token"]
			}`),
			handler: handleMergeRequest,
		},
		"merge_status": {
			description: "Return the latest merge verdict for an attempt, or report that none exists yet.",
			inputSchema: toolInputSchema(`{
				"type": "object",
				"properties": {
					"attempt": {"type": "string"},
					` + mcpCapabilityTokenProperty + `
				},
				"required": ["attempt", "capability_token"]
			}`),
			handler: handleMergeStatus,
		},
		"merge_why": {
			description: "Explain the latest merge decision: policy ref, decision, rationale, embedded policy input, and each evidence record with its standing and stale reasons.",
			inputSchema: toolInputSchema(`{
				"type": "object",
				"properties": {
					"attempt": {"type": "string"},
					` + mcpCapabilityTokenProperty + `
				},
				"required": ["attempt", "capability_token"]
			}`),
			handler: handleMergeWhy,
		},
		"review_approve": {
			description: "Record a human approval of an escalated attempt. Agents and the attempt's author are refused; a policy reject cannot be overridden.",
			inputSchema: toolInputSchema(`{
				"type": "object",
				"properties": {
					"attempt":   {"type": "string"},
					"rationale": {"type": "string", "description": "why the change is being approved"},
					` + mcpCapabilityTokenProperty + `
				},
				"required": ["attempt", "rationale", "capability_token"]
			}`),
			handler: handleReviewApprove,
		},
		"review_reject": {
			description: "Record a human rejection of an escalated attempt. Agents and the attempt's author are refused.",
			inputSchema: toolInputSchema(`{
				"type": "object",
				"properties": {
					"attempt":   {"type": "string"},
					"rationale": {"type": "string", "description": "why the change is being rejected"},
					` + mcpCapabilityTokenProperty + `
				},
				"required": ["attempt", "rationale", "capability_token"]
			}`),
			handler: handleReviewReject,
		},
	}
}

type mergeAttemptArgs struct {
	Attempt string `json:"attempt"`
}

type reviewArgs struct {
	Attempt   string `json:"attempt"`
	Rationale string `json:"rationale"`
}

func authorizeMerge(ctx context.Context, s *Server, raw json.RawMessage, tool, attemptID string) (specv1.CapabilityToken, specv1.Attempt, error) {
	token, err := s.requireCapabilityToken(raw, "")
	if err != nil {
		return token, specv1.Attempt{}, err
	}
	attempt, err := s.Graph.GetAttempt(ctx, attemptID)
	if err != nil {
		return token, specv1.Attempt{}, fmt.Errorf("%s: attempt %q: %w", tool, attemptID, err)
	}
	return token, attempt, s.checkIntent(token, attempt.Intent)
}

func handleMergeRequest(ctx context.Context, s *Server, raw json.RawMessage) (any, error) {
	var args mergeAttemptArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, &rpcError{code: ErrCodeInvalidParams, message: "merge_request: " + err.Error()}
	}
	if _, _, err := authorizeMerge(ctx, s, raw, "merge_request", args.Attempt); err != nil {
		return nil, err
	}
	verdict, err := s.Graph.EvaluateMerge(ctx, graph.EvaluateMergeParams{Attempt: args.Attempt}, s.Key)
	if err != nil {
		return nil, fmt.Errorf("merge_request: %w", err)
	}
	return verdict, nil
}

func handleMergeStatus(ctx context.Context, s *Server, raw json.RawMessage) (any, error) {
	var args mergeAttemptArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, &rpcError{code: ErrCodeInvalidParams, message: "merge_status: " + err.Error()}
	}
	if _, _, err := authorizeMerge(ctx, s, raw, "merge_status", args.Attempt); err != nil {
		return nil, err
	}
	verdict, err := s.Graph.LatestVerdict(ctx, args.Attempt)
	if err != nil {
		if errors.Is(err, graph.ErrNoVerdict) {
			return map[string]any{"attempt": args.Attempt, "verdict": nil}, nil
		}
		return nil, fmt.Errorf("merge_status: %w", err)
	}
	return map[string]any{"attempt": args.Attempt, "verdict": verdict}, nil
}

func handleMergeWhy(ctx context.Context, s *Server, raw json.RawMessage) (any, error) {
	var args mergeAttemptArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, &rpcError{code: ErrCodeInvalidParams, message: "merge_why: " + err.Error()}
	}
	if _, _, err := authorizeMerge(ctx, s, raw, "merge_why", args.Attempt); err != nil {
		return nil, err
	}
	why, err := s.Graph.MergeWhyFor(ctx, args.Attempt)
	if err != nil {
		return nil, fmt.Errorf("merge_why: %w", err)
	}
	return why, nil
}

func handleReviewApprove(ctx context.Context, s *Server, raw json.RawMessage) (any, error) {
	return handleReview(ctx, s, raw, true)
}

func handleReviewReject(ctx context.Context, s *Server, raw json.RawMessage) (any, error) {
	return handleReview(ctx, s, raw, false)
}

func handleReview(ctx context.Context, s *Server, raw json.RawMessage, approve bool) (any, error) {
	tool := "review_reject"
	if approve {
		tool = "review_approve"
	}
	var args reviewArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, &rpcError{code: ErrCodeInvalidParams, message: tool + ": " + err.Error()}
	}
	if strings.TrimSpace(args.Rationale) == "" {
		return nil, &rpcError{code: ErrCodeInvalidParams, message: tool + ": rationale is required"}
	}
	if !strings.HasPrefix(s.Principal, "human:") {
		return nil, &rpcError{code: ErrCodeInvalidParams, message: tool + ": only a human principal may review (server is " + s.Principal + ")"}
	}
	if _, _, err := authorizeMerge(ctx, s, raw, tool, args.Attempt); err != nil {
		return nil, err
	}
	verdict, err := s.Graph.ReviewVerdict(ctx, graph.ReviewParams{
		Attempt: args.Attempt, Reviewer: s.Principal, Approve: approve, Rationale: args.Rationale,
	}, s.Key)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", tool, err)
	}
	return verdict, nil
}
