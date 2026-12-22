package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mindfire-test/meiosis/internal/graph"
)

func newReviewCommand(settings *Settings) *cobra.Command {
	review := &cobra.Command{
		Use:   "review",
		Short: "Human approve or reject of an escalated merge attempt",
	}
	review.AddCommand(
		newReviewApproveCommand(settings),
		newReviewRejectCommand(settings),
	)
	return review
}

func newReviewApproveCommand(settings *Settings) *cobra.Command {
	return newReviewDecisionCommand(settings, true)
}

func newReviewRejectCommand(settings *Settings) *cobra.Command {
	return newReviewDecisionCommand(settings, false)
}

func newReviewDecisionCommand(settings *Settings, approve bool) *cobra.Command {
	var (
		f         intentFlags
		rationale string
	)
	use, short := "reject <attempt>", "Reject an escalated attempt"
	if approve {
		use, short = "approve <attempt>", "Approve an escalated attempt"
	}
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if rationale == "" {
				return errors.New("--reason is required")
			}
			h, err := openHuman(settings, &f)
			if err != nil {
				return err
			}
			defer h.close()
			if !hasHumanPrefix(h.name) {
				return fmt.Errorf("reviewer %q is not a human principal", h.name)
			}
			attempt, err := resolveAttemptRef(h.store, args[0])
			if err != nil {
				return err
			}
			verdict, err := h.store.ReviewVerdict(context.Background(), graph.ReviewParams{
				Attempt: attempt.ID, Reviewer: h.name, Approve: approve, Rationale: rationale,
			}, h.keys.PrivateKey)
			if err != nil {
				return err
			}
			if settings.Format == "json" {
				return writeJSON(cmd.OutOrStdout(), verdict)
			}
			return renderVerdict(cmd.OutOrStdout(), verdict)
		},
	}
	f.register(cmd)
	cmd.Flags().StringVar(&rationale, "reason", "", "why this decision is being recorded")
	_ = cmd.MarkFlagRequired("reason")
	return cmd
}

func hasHumanPrefix(principal string) bool {
	return strings.HasPrefix(principal, "human:")
}
