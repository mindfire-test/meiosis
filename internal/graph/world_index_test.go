package graph_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mindfire-test/meiosis/internal/gitops"
	"github.com/mindfire-test/meiosis/internal/graph"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/storage"
	"github.com/mindfire-test/meiosis/pkg/worlds"
)

func TestWorldManifestEmptyWorld(t *testing.T) {
	env := newAttemptEnv(t)
	got, err := env.store.WorldManifest(context.Background(), graph.EmptyWorld())
	if err != nil || len(got) != 0 {
		t.Fatalf("EmptyWorld manifest = %+v, %v", got, err)
	}
}

func TestSaveAndLoadWorldManifest(t *testing.T) {
	env := newAttemptEnv(t)
	ctx := context.Background()
	files := map[string][]byte{"a.txt": []byte("hello"), "b.txt": []byte("world")}
	manifest := worlds.ManifestFromFiles(files)
	tree, err := worlds.NewMemoryTree(files)
	if err != nil {
		t.Fatal(err)
	}
	world, err := worlds.New(ctx, tree)
	if err != nil {
		t.Fatal(err)
	}
	if err = env.store.SaveWorldManifest(ctx, world.Hash(), manifest); err != nil {
		t.Fatal(err)
	}
	got, err := env.store.WorldManifest(ctx, world.Hash())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(manifest) || got["a.txt"] != manifest["a.txt"] || got["b.txt"] != manifest["b.txt"] {
		t.Fatalf("WorldManifest = %+v, want %+v", got, manifest)
	}
	if err = env.store.SaveWorldManifest(ctx, world.Hash(), manifest); err != nil {
		t.Fatalf("identical re-put: %v", err)
	}
}

func TestSaveWorldManifestImmutableConflict(t *testing.T) {
	env := newAttemptEnv(t)
	ctx := context.Background()
	files := map[string][]byte{"a.txt": []byte("hello")}
	manifest := worlds.ManifestFromFiles(files)
	tree, err := worlds.NewMemoryTree(files)
	if err != nil {
		t.Fatal(err)
	}
	world, err := worlds.New(ctx, tree)
	if err != nil {
		t.Fatal(err)
	}
	if err = env.store.SaveWorldManifest(ctx, world.Hash(), manifest); err != nil {
		t.Fatal(err)
	}
	conflict := worlds.Manifest{"a.txt": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	err = env.store.SaveWorldManifest(ctx, world.Hash(), conflict)
	if !errors.Is(err, graph.ErrImmutable) {
		t.Fatalf("conflicting put = %v, want ErrImmutable", err)
	}
}

func TestWorldManifestUnknown(t *testing.T) {
	env := newAttemptEnv(t)
	var unknown specv1.WorldHash
	copy(unknown[:], bytes.Repeat([]byte{0xab}, 32))
	_, err := env.store.WorldManifest(context.Background(), unknown)
	if !errors.Is(err, graph.ErrUnknownWorld) {
		t.Fatalf("unknown world = %v, want ErrUnknownWorld", err)
	}
}

func TestDiffWorldsAcrossSurfaces(t *testing.T) {
	env := newAttemptEnv(t)
	ctx := context.Background()
	intent := env.intent(t, specv1.ScopeModeWarn)

	attempt := env.open(t, intent)
	if _, err := env.write(attempt, "src/a.txt", "one"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.write(attempt, "src/b.txt", "two"); err != nil {
		t.Fatal(err)
	}
	committed, err := env.store.CommitAttempt(ctx, graph.CommitParams{Attempt: attempt.ID, Author: "agent:impl"}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	world1 := committed.Attempt.World

	attempt2, err := env.store.OpenAttempt(ctx, graph.OpenAttemptParams{
		Intent: intent.ID, Author: "agent:impl", BaseWorld: world1,
	}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = env.write(attempt2, "src/a.txt", "one-v2"); err != nil {
		t.Fatal(err)
	}
	if _, err = env.store.WriteFile(ctx, graph.WriteParams{
		Attempt: attempt2.ID, Author: "agent:impl", Path: "src/b.txt", Delete: true,
	}, env.keys.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if _, err = env.write(attempt2, "src/c.txt", "three"); err != nil {
		t.Fatal(err)
	}
	committed2, err := env.store.CommitAttempt(ctx, graph.CommitParams{Attempt: attempt2.ID, Author: "agent:impl"}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	diff, err := env.store.DiffWorlds(ctx, world1, committed2.Attempt.World)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Changes) != 3 {
		t.Fatalf("DiffWorlds = %+v, want 3 changes", diff.Changes)
	}
	byPath := map[string]worlds.ManifestChange{}
	for _, c := range diff.Changes {
		byPath[c.Path] = c
	}
	if byPath["src/a.txt"].Kind != worlds.Modified ||
		byPath["src/b.txt"].Kind != worlds.Deleted ||
		byPath["src/c.txt"].Kind != worlds.Added {
		t.Fatalf("DiffWorlds kinds = %+v", diff.Changes)
	}
}

func TestCommitAndRefUpdateShareKindWorldBytes(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	env := newAttemptEnv(t)
	ctx := context.Background()
	intent := env.intent(t, specv1.ScopeModeWarn)

	files := map[string]string{"src/a.go": "package a\n", "src/b.go": "package b\n"}
	attempt := env.open(t, intent)
	for path, content := range files {
		if _, err := env.write(attempt, path, content); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := env.store.CommitAttempt(ctx, graph.CommitParams{Attempt: attempt.ID, Author: "agent:impl"}, env.keys.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	runGit(t, dir, "init", "-q", "-b", "main")
	for path, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(path))
		if err = os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, dir, "add", "-A")
	runGit(t, dir, "commit", "-q", "-m", "same tree")
	tip := strings.TrimSpace(runGit(t, dir, "rev-parse", "HEAD"))
	repo := gitops.Repo{Dir: filepath.Join(dir, ".git")}
	hash, manifest, err := repo.WorldManifest(ctx, tip)
	if err != nil {
		t.Fatal(err)
	}
	if hash != committed.Attempt.World {
		t.Fatalf("git world %s != attempt world %s", hash, committed.Attempt.World)
	}
	if _, err = env.store.RecordRefUpdate(ctx, graph.RefUpdateParams{
		Repo: "r", Ref: "refs/heads/main", NewCommit: tip,
		World: hash, Manifest: manifest, Intent: intent.ID, PushedBy: "agent:impl", SignedBy: "human:lakin",
	}, env.keys.PrivateKey); err != nil {
		t.Fatal(err)
	}

	attemptBytes, err := env.backend.Get(ctx, storage.KindWorld, committed.Attempt.World.String())
	if err != nil {
		t.Fatal(err)
	}
	refBytes, err := env.backend.Get(ctx, storage.KindWorld, hash.String())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(attemptBytes, refBytes) {
		t.Fatalf("KindWorld bytes differ:\nattempt=%s\nref=%s", attemptBytes, refBytes)
	}
}

func TestWorldIndexAdapter(t *testing.T) {
	env := newAttemptEnv(t)
	idx := env.store.WorldIndex()
	got, err := idx.Manifest(context.Background(), graph.EmptyWorld())
	if err != nil || len(got) != 0 {
		t.Fatalf("WorldIndex.Manifest(EmptyWorld) = %+v, %v", got, err)
	}
	diff, err := idx.DiffWorlds(context.Background(), graph.EmptyWorld(), graph.EmptyWorld())
	if err != nil || !diff.IsEmpty() {
		t.Fatalf("WorldIndex.DiffWorlds(empty, empty) = %+v, %v", diff, err)
	}
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}
