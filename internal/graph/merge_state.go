package graph

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"

	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/storage"
)

var (
	// ErrNoAttemptForWorld is returned when no open attempt produced the
	// given world hash.
	ErrNoAttemptForWorld = errors.New("graph: no attempt for world")
	// ErrAttemptNotOpen is returned when marking an attempt that is not open.
	ErrAttemptNotOpen = errors.New("graph: attempt is not open")
)

// AttemptForWorld returns the oldest attempt whose current world equals world.
// Uncommitted attempts (world == base) are skipped: they have not produced a
// tree that can be pushed.
func (s *Store) AttemptForWorld(ctx context.Context, world specv1.WorldHash) (specv1.Attempt, error) {
	if world == EmptyWorld() {
		return specv1.Attempt{}, ErrNoAttemptForWorld
	}
	attempts, err := s.ListAttempts(ctx, "")
	if err != nil {
		return specv1.Attempt{}, err
	}
	var best specv1.Attempt
	for _, a := range attempts {
		if a.World != world || a.World == a.BaseWorld {
			continue
		}
		if best.ID == "" || a.CreatedAt.Before(best.CreatedAt) {
			best = a
		}
	}
	if best.ID == "" {
		return specv1.Attempt{}, ErrNoAttemptForWorld
	}
	return best, nil
}

// MarkMerged moves an attempt and its intent to merged after a successful
// push of that attempt's world to a protected ref (issue #75).
func (s *Store) MarkMerged(ctx context.Context, attemptID, by string, key ed25519.PrivateKey) error {
	if by == "" {
		return fmt.Errorf("%w: updater principal is required", ErrInvalidParams)
	}
	return s.backend.Transaction(ctx, func(tx storage.Tx) error {
		attempt, err := loadAttempt(ctx, tx, attemptID)
		if err != nil {
			return err
		}
		if attempt.Status == specv1.AttemptStatusMerged {
			return nil
		}
		if attempt.Status != specv1.AttemptStatusOpen {
			return fmt.Errorf("%w: %s is %s", ErrAttemptNotOpen, attempt.ID, attempt.Status)
		}
		attempt.Status = specv1.AttemptStatusMerged
		if err = putAttemptState(ctx, tx, &attempt, key); err != nil {
			return err
		}
		view, err := loadIntentView(ctx, tx, attempt.Intent)
		if err != nil {
			return err
		}
		if view.CurrentStatus == specv1.IntentStatusMerged {
			return nil
		}
		return writeIntentState(ctx, tx, specv1.IntentState{
			Intent: view.ID, Status: specv1.IntentStatusMerged,
			SupersededBy: view.SupersededBy, UpdatedBy: by,
		}, key)
	})
}
