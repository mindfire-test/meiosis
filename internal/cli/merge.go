package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/mindfire-test/meiosis/internal/graph"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
)

func newMergeCommand(settings *Settings) *cobra.Command {
	merge := &cobra.Command{
		Use:   "merge",
		Short: "Evaluate and inspect merge verdicts for an attempt",
	}
	merge.AddCommand(
		newMergeRequestCommand(settings),
		newMergeStatusCommand(settings),
		newMergeWhyCommand(settings),
	)
	return merge
}

func newMergeRequestCommand(settings *Settings) *cobra.Command {
	var f intentFlags
	cmd := &cobra.Command{
		Use:   "request <attempt>",
		Short: "Run the merge policy and store a signed verdict",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			h, err := openHuman(settings, &f)
			if err != nil {
				return err
			}
			defer h.close()
			attempt, err := resolveAttemptRef(h.store, args[0])
			if err != nil {
				return err
			}
			verdict, err := h.store.EvaluateMerge(context.Background(), graph.EvaluateMergeParams{
				Attempt: attempt.ID,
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
	return cmd
}

func newMergeStatusCommand(settings *Settings) *cobra.Command {
	var dbPath string
	cmd := &cobra.Command{
		Use:   "status <attempt>",
		Short: "Show the latest merge verdict for an attempt",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, closeStore, err := openGraph(settings, dbPath)
			if err != nil {
				return err
			}
			defer closeStore()
			attempt, err := resolveAttemptRef(store, args[0])
			if err != nil {
				return err
			}
			verdict, err := store.LatestVerdict(context.Background(), attempt.ID)
			if err != nil {
				return err
			}
			if settings.Format == "json" {
				return writeJSON(cmd.OutOrStdout(), verdict)
			}
			return renderVerdict(cmd.OutOrStdout(), verdict)
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", "", "path to the store database (default: <repo>/.meiosis/meiosisd.db)")
	return cmd
}

func newMergeWhyCommand(settings *Settings) *cobra.Command {
	var dbPath string
	cmd := &cobra.Command{
		Use:   "why <attempt>",
		Short: "Explain the merge decision: policy, rationale and evidence standing",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, closeStore, err := openGraph(settings, dbPath)
			if err != nil {
				return err
			}
			defer closeStore()
			attempt, err := resolveAttemptRef(store, args[0])
			if err != nil {
				return err
			}
			why, err := store.MergeWhyFor(context.Background(), attempt.ID)
			if err != nil {
				return err
			}
			if settings.Format == "json" {
				return writeJSON(cmd.OutOrStdout(), why)
			}
			return renderMergeWhy(cmd.OutOrStdout(), why)
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", "", "path to the store database (default: <repo>/.meiosis/meiosisd.db)")
	return cmd
}

func resolveAttemptRef(store *graph.Store, ref string) (specv1.Attempt, error) {
	attempts, err := store.ListAttempts(context.Background(), "")
	if err != nil {
		return specv1.Attempt{}, err
	}
	return resolveAttempt(attempts, ref)
}

func renderVerdict(w io.Writer, v specv1.Verdict) error {
	world := "none"
	if v.World != nil {
		world = v.World.Short()
	}
	_, err := fmt.Fprintf(w, "decision   %s\nattempt    %s\nworld      %s\ndecided_by %s\npolicy     %s\nrisk       blast=%d sensitive=%v\nrationale  %s\ndecided_at %s\n",
		v.Decision, v.Attempt, world, v.DecidedBy, v.PolicyRef,
		v.Risk.BlastRadius, v.Risk.SensitivePaths,
		v.Rationale, v.DecidedAt.UTC().Format("2006-01-02T15:04:05Z"))
	return err
}

func renderMergeWhy(w io.Writer, why graph.MergeWhy) error {
	p := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }
	p("attempt  %s\n", why.Attempt)
	if why.Verdict == nil {
		p("verdict  none\n")
	} else {
		v := why.Verdict
		p("decision %s\n", v.Decision)
		if v.World != nil {
			p("world    %s\n", v.World.Short())
		}
		p("policy   %s\n", v.PolicyRef)
		p("by       %s\n", v.DecidedBy)
		p("rationale %s\n", v.Rationale)
		if len(v.Risk.SensitivePaths) > 0 {
			p("sensitive %s\n", strings.Join(v.Risk.SensitivePaths, ", "))
		}
		if len(why.PolicyIn) > 0 {
			p("policy_in %s\n", string(why.PolicyIn))
		}
	}
	if len(why.Evidence) == 0 {
		p("evidence none\n")
		return nil
	}
	p("evidence\n")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tKIND\tOUTCOME\tSTANDING\tCOUNTS\tREASONS")
	for _, e := range why.Evidence {
		reasons := make([]string, 0, len(e.Reasons))
		for _, r := range e.Reasons {
			if r.Path != "" {
				reasons = append(reasons, r.Path+":"+r.Change)
			} else {
				reasons = append(reasons, r.Change)
			}
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%t\t%s\n",
			shortID(e.Evidence.ID), e.Evidence.Kind, e.Evidence.Outcome,
			e.Standing, e.Counts(), strings.Join(reasons, ", "))
	}
	return tw.Flush()
}
