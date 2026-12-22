package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mindfire-test/meiosis/internal/graph"
)

func newStandingCommand(settings *Settings) *cobra.Command {
	var dbPath, ref, name string
	cmd := &cobra.Command{
		Use:   "standing [ATTEMPT]",
		Short: "Show whether delivered changes are still verified, and which push made them stale",
		Long: `With no argument, judge every change delivered to the ref against its tip and
list the attempts and intents that are stale. With an attempt, show that
change's standing in full: the push that delivered it, the requirements it
meets, and, when stale, the commit, pusher and path that invalidated it.

Standing is computed from the recorded pushes and their world manifests, not
from the working directory, so it is the same wherever it is asked.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, closeStore, err := openGraph(settings, dbPath)
			if err != nil {
				return err
			}
			defer closeStore()
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			repo, err := repoForRef(ctx, store, name, ref)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(args) == 0 {
				report, refErr := store.RefStanding(ctx, graph.RefStandingParams{Repo: repo, Ref: ref, Requirements: graph.DefaultRequirements()})
				if refErr != nil {
					return refErr
				}
				if settings.Format == "json" {
					return writeJSON(out, report)
				}
				return renderRefStanding(out, report)
			}
			attempts, err := store.ListAttempts(ctx, "")
			if err != nil {
				return err
			}
			attempt, err := resolveAttempt(attempts, args[0])
			if err != nil {
				return err
			}
			standing, err := store.ChangeStanding(ctx, graph.ChangeStandingParams{Attempt: attempt.ID, Repo: repo, Ref: ref, Requirements: graph.DefaultRequirements()})
			if err != nil {
				return err
			}
			if settings.Format == "json" {
				return writeJSON(out, standing)
			}
			return renderChangeStanding(out, standing)
		},
	}
	cmd.Flags().StringVar(&ref, "ref", "refs/heads/main", "the ref changes were delivered to")
	cmd.Flags().StringVar(&name, "name", "", "repository name on the server (default: the only one with pushes to --ref)")
	cmd.Flags().StringVar(&dbPath, "db", "", "path to the store database (default: <repo>/.meiosis/meiosisd.db)")
	return cmd
}

// repoForRef returns the server repository to judge: name if given, otherwise
// the only repository with pushes recorded to ref.
func repoForRef(ctx context.Context, store *graph.Store, name, ref string) (string, error) {
	if name != "" {
		return name, nil
	}
	repo, err := store.RepoForRef(ctx, ref)
	switch {
	case errors.Is(err, graph.ErrNoRefUpdates):
		return "", fmt.Errorf("no pushes to %s are recorded; push through `mei serve` first, or pass --name", ref)
	case errors.Is(err, graph.ErrAmbiguousRepo):
		return "", fmt.Errorf("%w: pass --name", err)
	}
	return repo, err
}

func renderChangeStanding(w io.Writer, s graph.ChangeStanding) error {
	_, _ = fmt.Fprintf(w, "attempt    %s\n", s.Attempt)
	_, _ = fmt.Fprintf(w, "intent     %s\n", s.Intent)
	_, _ = fmt.Fprintf(w, "ref        %s %s (tip world %s)\n", s.Repo, s.Ref, s.Head.Short())
	_, _ = fmt.Fprintf(w, "state      %s\n", strings.ToUpper(string(s.State)))
	if s.Landed == nil {
		_, _ = fmt.Fprintln(w, "landed     never: no push to this ref carried the attempt's world")
	} else {
		_, _ = fmt.Fprintf(w, "landed     commit %s by %s at %s\n", shortCommit(s.Landed.Commit), s.Landed.PushedBy, s.Landed.At.Format(time.RFC3339))
	}
	if len(s.Unmet) > 0 {
		kinds := make([]string, 0, len(s.Unmet))
		for _, k := range s.Unmet {
			kinds = append(kinds, string(k))
		}
		_, _ = fmt.Fprintf(w, "unmet      %s (no independent passing record that is fresh or carried)\n", strings.Join(kinds, ", "))
	}
	if s.Invalidation != nil {
		_, _ = fmt.Fprintf(w, "stale by   %s\n", describeInvalidation(*s.Invalidation))
	} else if s.State == graph.ChangeStale && len(s.Unmet) > 0 {
		_, _ = fmt.Fprintln(w, "stale by   no push: the supporting evidence expired or was superseded")
	}
	if len(s.Pins) > 0 {
		_, _ = fmt.Fprintln(w, "pins")
		for _, p := range s.Pins {
			line := fmt.Sprintf("  %-9s %s", p.Status, p.Ref)
			if p.InvalidatedBy != nil {
				line += "  " + describeInvalidation(*p.InvalidatedBy)
			}
			_, _ = fmt.Fprintln(w, line)
		}
	}
	return nil
}

func renderRefStanding(w io.Writer, r graph.RefStanding) error {
	if len(r.Changes) == 0 && len(r.Stale) == 0 {
		_, err := fmt.Fprintf(w, "no changes delivered to %s %s\n", r.Repo, r.Ref)
		return err
	}
	_, _ = fmt.Fprintf(w, "%s %s, tip world %s\n\n", r.Repo, r.Ref, r.Head.Short())
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "STATE\tATTEMPT\tINTENT\tLANDED\tWHY")
	for _, c := range r.Changes {
		landed, why := "-", ""
		if c.Landed != nil {
			landed = shortCommit(c.Landed.Commit)
		}
		switch {
		case c.Invalidation != nil:
			why = describeInvalidation(*c.Invalidation)
		case c.State == graph.ChangeStale && len(c.Unmet) == 0:
			why = "pinned context changed"
		case c.State == graph.ChangeStale:
			why = "evidence expired or superseded"
		case c.State == graph.ChangeUnverified:
			why = "requirements never met"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", strings.ToUpper(string(c.State)), shortID(c.Attempt), shortID(c.Intent), landed, why)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(r.Stale) == 0 {
		return nil
	}
	_, _ = fmt.Fprintln(w, "\nstale dependents")
	for _, d := range r.Stale {
		where := "in flight"
		if d.Landed {
			where = "delivered"
		}
		why := "no push to blame"
		if d.Invalidation != nil {
			why = describeInvalidation(*d.Invalidation)
		}
		_, _ = fmt.Fprintf(w, "  %s (%s, intent %s %q, %s): %s, %s\n", shortID(d.Attempt), where, shortID(d.Intent), d.IntentTitle, d.IntentStatus, d.Cause, why)
	}
	_, err := fmt.Fprintf(w, "\nstale intents: %s\n", strings.Join(r.StaleIntents, ", "))
	return err
}

// describeInvalidation says which push broke a change and how.
func describeInvalidation(inv graph.Invalidation) string {
	what := inv.Path + " " + inv.Change
	if inv.Path == "" {
		what = "the world changed (no footprint)"
	}
	return fmt.Sprintf("commit %s by %s at %s: %s", shortCommit(inv.Commit), inv.PushedBy, inv.At.Format(time.RFC3339), what)
}

func shortCommit(commit string) string {
	if len(commit) > 12 {
		return commit[:12]
	}
	return commit
}
