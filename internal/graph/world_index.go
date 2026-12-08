package graph

import (
	"context"
	"fmt"

	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/storage"
	"github.com/mindfire-test/meiosis/pkg/worlds"
)

// WorldIndex retrieves and diffs world manifests by WorldHash across attempt
// worlds, pushed Git worlds, and EmptyWorld().
type WorldIndex interface {
	Manifest(ctx context.Context, world specv1.WorldHash) (worlds.Manifest, error)
	DiffWorlds(ctx context.Context, from, to specv1.WorldHash) (worlds.ChangeSet, error)
}

type storeWorldIndex struct{ store *Store }

// WorldIndex returns a WorldIndex backed by this store.
func (s *Store) WorldIndex() WorldIndex {
	return storeWorldIndex{store: s}
}

func (w storeWorldIndex) Manifest(ctx context.Context, world specv1.WorldHash) (worlds.Manifest, error) {
	return w.store.WorldManifest(ctx, world)
}

func (w storeWorldIndex) DiffWorlds(ctx context.Context, from, to specv1.WorldHash) (worlds.ChangeSet, error) {
	return w.store.DiffWorlds(ctx, from, to)
}

// WorldManifest returns the persisted path→digest map for world. EmptyWorld()
// yields an empty manifest without a storage lookup. Missing worlds return
// ErrUnknownWorld.
func (s *Store) WorldManifest(ctx context.Context, world specv1.WorldHash) (worlds.Manifest, error) {
	if world == EmptyWorld() {
		return worlds.Manifest{}, nil
	}
	manifest, err := loadManifest(ctx, s.backend, world)
	if err != nil {
		return nil, err
	}
	return worlds.Manifest(manifest), nil
}

// DiffWorlds returns the deterministic file-level ChangeSet between two worlds.
func (s *Store) DiffWorlds(ctx context.Context, from, to specv1.WorldHash) (worlds.ChangeSet, error) {
	before, err := s.WorldManifest(ctx, from)
	if err != nil {
		return worlds.ChangeSet{}, err
	}
	after, err := s.WorldManifest(ctx, to)
	if err != nil {
		return worlds.ChangeSet{}, err
	}
	return worlds.DiffManifests(before, after), nil
}

// SaveWorldManifest persists manifest under storage.KindWorld keyed by
// world.String(). EmptyWorld() is a no-op. Identical re-writes are idempotent;
// conflicting bytes fail with ErrImmutable.
func (s *Store) SaveWorldManifest(ctx context.Context, world specv1.WorldHash, manifest worlds.Manifest) error {
	return s.backend.Transaction(ctx, func(tx storage.Tx) error {
		return saveWorldManifestTx(ctx, tx, world, manifest)
	})
}

func saveWorldManifestTx(ctx context.Context, tx storage.Tx, world specv1.WorldHash, manifest worlds.Manifest) error {
	if world == EmptyWorld() {
		return nil
	}
	if manifest == nil {
		manifest = worlds.Manifest{}
	}
	data, err := specv1.Canonicalize(map[string]string(manifest))
	if err != nil {
		return fmt.Errorf("graph: encode world manifest: %w", err)
	}
	if err = putImmutable(ctx, tx, storage.KindWorld, world.String(), data); err != nil {
		return fmt.Errorf("graph: persist world: %w", err)
	}
	return nil
}
