package mcp

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/mindfire-test/meiosis/internal/graph"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

const defaultStandingRef = "refs/heads/main"

// standingTools returns the change_standing tool.
func standingTools() map[string]tool {
	return map[string]tool{
		"change_standing": {
			description: "Whether changes delivered to a ref are still verified (FR-4.10). With an attempt: that change's state (verified, stale or unverified), the push that delivered it, unmet requirements, and, when stale, the commit, pusher and path that invalidated it, plus its pinned documents. Without: every change delivered to the ref, and the attempts and intents that are stale. Computed from recorded pushes and world manifests on every call.",
			inputSchema: toolInputSchema(`{
				"type": "object",
				"properties": {
					"attempt": {"type": "string", "description": "the attempt whose change to judge; omit for the whole ref"},
					"repo":    {"type": "string", "description": "repository name on the server; default: the only one with pushes to ref"},
					"ref":     {"type": "string", "description": "default refs/heads/main"},
					` + mcpCapabilityTokenProperty + `
				},
				"required": ["capability_token"]
			}`),
			handler: handleChangeStanding,
		},
	}
}

type changeStandingArgs struct {
	Attempt string `json:"attempt,omitempty"`
	Repo    string `json:"repo,omitempty"`
	Ref     string `json:"ref,omitempty"`
}

func handleChangeStanding(ctx context.Context, s *Server, raw json.RawMessage) (any, error) {
	var args changeStandingArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, &rpcError{code: ErrCodeInvalidParams, message: "change_standing: " + err.Error()}
	}
	token, err := s.requireCapabilityToken(raw, "")
	if err != nil {
		return nil, err
	}
	if args.Ref == "" {
		args.Ref = defaultStandingRef
	}
	if args.Repo == "" {
		if args.Repo, err = s.Graph.RepoForRef(ctx, args.Ref); err != nil {
			return nil, fmt.Errorf("change_standing: %w", err)
		}
	}

	if args.Attempt != "" {
		attempt, getErr := s.Graph.GetAttempt(ctx, args.Attempt)
		if getErr != nil {
			return nil, fmt.Errorf("change_standing: attempt %q: %w", args.Attempt, getErr)
		}
		if err = s.checkIntent(token, attempt.Intent); err != nil {
			return nil, err
		}
		standing, csErr := s.Graph.ChangeStanding(ctx, graph.ChangeStandingParams{
			Attempt: attempt.ID, Repo: args.Repo, Ref: args.Ref, Requirements: graph.DefaultRequirements(),
		})
		if csErr != nil {
			return nil, fmt.Errorf("change_standing: %w", csErr)
		}
		return standing, nil
	}

	report, err := s.Graph.RefStanding(ctx, graph.RefStandingParams{Repo: args.Repo, Ref: args.Ref, Requirements: graph.DefaultRequirements()})
	if err != nil {
		return nil, fmt.Errorf("change_standing: %w", err)
	}
	// A token bound to an intent sees only that intent's changes.
	if s.IssuerKey != nil && token.Intent != specv1.CapabilityTokenAnyIntent {
		report = onlyIntent(report, token.Intent)
	}
	return report, nil
}

func onlyIntent(r graph.RefStanding, intent string) graph.RefStanding {
	changes := []graph.ChangeStanding{}
	for _, c := range r.Changes {
		if c.Intent == intent {
			changes = append(changes, c)
		}
	}
	stale := []graph.StaleDependent{}
	for _, d := range r.Stale {
		if d.Intent == intent {
			stale = append(stale, d)
		}
	}
	intents := []string{}
	if len(stale) > 0 {
		intents = append(intents, intent)
	}
	r.Changes, r.Stale, r.StaleIntents = changes, stale, intents
	return r
}
