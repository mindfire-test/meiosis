package worlds

import (
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/zeebo/blake3"
)

// Manifest is a canonical map from repository-relative path to the 64-hex
// BLAKE3-256 digest of that file's content. It is the exact format persisted
// in storage.KindWorld and used for ChangeSet computation.
type Manifest map[string]string

// ManifestChange describes one file-level difference between two manifests.
type ManifestChange struct {
	Path   string
	Kind   ChangeKind
	Before string // 64-hex BLAKE3 digest, empty for Added
	After  string // 64-hex BLAKE3 digest, empty for Deleted
}

// ChangeSet is a deterministic, path-sorted list of file-level changes between
// two manifests.
type ChangeSet struct {
	Changes []ManifestChange
}

// IsEmpty reports whether the change set contains no changes.
func (c ChangeSet) IsEmpty() bool {
	return len(c.Changes) == 0
}

// Apply applies the change set to a base manifest and returns the resulting
// manifest. The base manifest is not modified.
func (c ChangeSet) Apply(base Manifest) Manifest {
	result := make(Manifest, len(base)+len(c.Changes))
	for k, v := range base {
		result[k] = v
	}
	for _, change := range c.Changes {
		switch change.Kind {
		case Added, Modified:
			result[change.Path] = change.After
		case Deleted:
			delete(result, change.Path)
		}
	}
	return result
}

// DiffManifests computes the deterministic file-level changes from before to
// after. The returned ChangeSet is sorted by path and contains only Added,
// Modified, and Deleted entries with their before/after digests.
func DiffManifests(before, after Manifest) ChangeSet {
	paths := make(map[string]struct{}, len(before)+len(after))
	for path := range before {
		paths[path] = struct{}{}
	}
	for path := range after {
		paths[path] = struct{}{}
	}
	ordered := make([]string, 0, len(paths))
	for path := range paths {
		ordered = append(ordered, path)
	}
	sort.Strings(ordered)

	changes := make([]ManifestChange, 0)
	for _, path := range ordered {
		oldDigest, existedBefore := before[path]
		newDigest, existsAfter := after[path]
		switch {
		case !existedBefore:
			changes = append(changes, ManifestChange{Path: path, Kind: Added, After: newDigest})
		case !existsAfter:
			changes = append(changes, ManifestChange{Path: path, Kind: Deleted, Before: oldDigest})
		case oldDigest != newDigest:
			changes = append(changes, ManifestChange{Path: path, Kind: Modified, Before: oldDigest, After: newDigest})
		}
	}
	return ChangeSet{Changes: changes}
}

// ManifestFromFiles computes a Manifest from a map of path to content.
// This is a convenience for tests and in-memory operations.
func ManifestFromFiles(files map[string][]byte) Manifest {
	manifest := make(Manifest, len(files))
	for path, content := range files {
		manifest[path] = blake3Digest(content)
	}
	return manifest
}

// blake3Digest returns the 64-hex BLAKE3-256 digest of the given content.
func blake3Digest(content []byte) string {
	hash := blake3.Sum256(content)
	return hex.EncodeToString(hash[:])
}

// ErrInvalidManifest is returned when a manifest fails validation.
var ErrInvalidManifest = errors.New("invalid manifest")

// ValidateManifest checks that a manifest is well-formed: all paths are valid
// repo paths and all digests are 64-hex lowercase.
func ValidateManifest(m Manifest) error {
	for path, digest := range m {
		if !specv1.ValidRepoPath(path) {
			return fmt.Errorf("%w: invalid path %q", ErrInvalidManifest, path)
		}
		if len(digest) != 64 {
			return fmt.Errorf("%w: digest for %q is not 64 hex chars", ErrInvalidManifest, path)
		}
		for i := range 64 {
			c := digest[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return fmt.Errorf("%w: digest for %q contains non-hex character", ErrInvalidManifest, path)
			}
		}
	}
	return nil
}
