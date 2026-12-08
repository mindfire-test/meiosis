package worlds

import (
	"math/rand"
	"strconv"
	"strings"
	"testing"
)

func TestDiffManifestsEmpty(t *testing.T) {
	diff := DiffManifests(Manifest{}, Manifest{})
	if !diff.IsEmpty() {
		t.Fatalf("empty manifests produced changes: %+v", diff.Changes)
	}
}

func TestDiffManifestsIdentical(t *testing.T) {
	m := Manifest{"a.txt": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	diff := DiffManifests(m, m)
	if !diff.IsEmpty() {
		t.Fatalf("identical manifests produced changes: %+v", diff.Changes)
	}
}

func TestDiffManifestsAdded(t *testing.T) {
	diff := DiffManifests(Manifest{}, Manifest{
		"new.txt": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	})
	if len(diff.Changes) != 1 {
		t.Fatalf("changes = %d, want 1", len(diff.Changes))
	}
	c := diff.Changes[0]
	if c.Path != "new.txt" || c.Kind != Added || c.Before != "" ||
		c.After != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("change = %+v", c)
	}
}

func TestDiffManifestsDeleted(t *testing.T) {
	diff := DiffManifests(Manifest{
		"old.txt": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
	}, Manifest{})
	if len(diff.Changes) != 1 {
		t.Fatalf("changes = %d, want 1", len(diff.Changes))
	}
	c := diff.Changes[0]
	if c.Path != "old.txt" || c.Kind != Deleted || c.After != "" ||
		c.Before != "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" {
		t.Fatalf("change = %+v", c)
	}
}

func TestDiffManifestsModified(t *testing.T) {
	diff := DiffManifests(
		Manifest{"file.txt": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},
		Manifest{"file.txt": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"},
	)
	if len(diff.Changes) != 1 {
		t.Fatalf("changes = %d, want 1", len(diff.Changes))
	}
	c := diff.Changes[0]
	if c.Path != "file.txt" || c.Kind != Modified ||
		c.Before != "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" ||
		c.After != "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" {
		t.Fatalf("change = %+v", c)
	}
}

func TestDiffManifestsMixed(t *testing.T) {
	before := Manifest{
		"a.txt": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"b.txt": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"c.txt": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
	}
	after := Manifest{
		"a.txt": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"b.txt": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbf",
		"d.txt": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
	}
	diff := DiffManifests(before, after)
	if len(diff.Changes) != 3 {
		t.Fatalf("changes = %d, want 3: %+v", len(diff.Changes), diff.Changes)
	}
	if diff.Changes[0].Path != "b.txt" || diff.Changes[0].Kind != Modified {
		t.Fatalf("first change = %+v, want modified b.txt", diff.Changes[0])
	}
	if diff.Changes[1].Path != "c.txt" || diff.Changes[1].Kind != Deleted {
		t.Fatalf("second change = %+v, want deleted c.txt", diff.Changes[1])
	}
	if diff.Changes[2].Path != "d.txt" || diff.Changes[2].Kind != Added {
		t.Fatalf("third change = %+v, want added d.txt", diff.Changes[2])
	}
}

func TestChangeSetApply(t *testing.T) {
	base := Manifest{
		"a.txt": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"b.txt": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}
	diff := ChangeSet{Changes: []ManifestChange{
		{Path: "a.txt", Kind: Modified, Before: base["a.txt"], After: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
		{Path: "c.txt", Kind: Added, After: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},
		{Path: "b.txt", Kind: Deleted, Before: base["b.txt"]},
	}}
	result := diff.Apply(base)
	if len(result) != 2 || result["a.txt"] != "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" ||
		result["c.txt"] != "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" {
		t.Fatalf("Apply = %+v", result)
	}
	if _, ok := result["b.txt"]; ok {
		t.Fatal("deleted path still present")
	}
}

func TestChangeSetApplyEmpty(t *testing.T) {
	base := Manifest{"a.txt": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	result := ChangeSet{}.Apply(base)
	if !manifestsEqual(result, base) {
		t.Fatalf("Apply(empty) = %+v, want %+v", result, base)
	}
}

func TestValidateManifest(t *testing.T) {
	valid := Manifest{"a.txt": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	if err := ValidateManifest(valid); err != nil {
		t.Fatalf("ValidateManifest(valid) = %v", err)
	}
	if err := ValidateManifest(Manifest{"../bad": valid["a.txt"]}); err == nil {
		t.Fatal("invalid path accepted")
	}
	if err := ValidateManifest(Manifest{"a.txt": "short"}); err == nil {
		t.Fatal("short digest accepted")
	}
	if err := ValidateManifest(Manifest{"a.txt": "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg"}); err == nil {
		t.Fatal("non-hex digest accepted")
	}
}

func TestDiffManifestsReflexive(t *testing.T) {
	for i := range 100 {
		m := randomManifest(rand.Intn(50))
		if diff := DiffManifests(m, m); !diff.IsEmpty() {
			t.Fatalf("Diff(M, M) not empty for iteration %d: %+v", i, diff.Changes)
		}
	}
}

func TestDiffManifestsApply(t *testing.T) {
	for i := range 100 {
		a := randomManifest(rand.Intn(50))
		b := randomManifest(rand.Intn(50))
		result := DiffManifests(a, b).Apply(a)
		if !manifestsEqual(result, b) {
			t.Fatalf("Apply(Diff(A, B)) != B for iteration %d", i)
		}
	}
}

func TestDiffManifestsSymmetry(t *testing.T) {
	for i := range 100 {
		a := randomManifest(rand.Intn(50))
		b := randomManifest(rand.Intn(50))
		diffAB := DiffManifests(a, b)
		diffBA := DiffManifests(b, a)
		if len(diffAB.Changes) != len(diffBA.Changes) {
			t.Fatalf("change count mismatch for iteration %d: %d vs %d", i, len(diffAB.Changes), len(diffBA.Changes))
		}
		for j, changeAB := range diffAB.Changes {
			changeBA := diffBA.Changes[j]
			if changeAB.Path != changeBA.Path {
				t.Fatalf("path mismatch at %d for iteration %d: %s vs %s", j, i, changeAB.Path, changeBA.Path)
			}
			switch changeAB.Kind {
			case Added:
				if changeBA.Kind != Deleted || changeAB.After != changeBA.Before {
					t.Fatalf("Added/Deleted mismatch at %d for iteration %d", j, i)
				}
			case Deleted:
				if changeBA.Kind != Added || changeAB.Before != changeBA.After {
					t.Fatalf("Deleted/Added mismatch at %d for iteration %d", j, i)
				}
			case Modified:
				if changeBA.Kind != Modified || changeAB.Before != changeBA.After || changeAB.After != changeBA.Before {
					t.Fatalf("Modified swap mismatch at %d for iteration %d", j, i)
				}
			}
		}
	}
}

func TestManifestFromFiles(t *testing.T) {
	files := map[string][]byte{"a.txt": []byte("hello"), "b.txt": []byte("world")}
	manifest := ManifestFromFiles(files)
	if len(manifest) != 2 ||
		manifest["a.txt"] != blake3Digest([]byte("hello")) ||
		manifest["b.txt"] != blake3Digest([]byte("world")) {
		t.Fatalf("ManifestFromFiles = %+v", manifest)
	}
}

func TestAddWithDigestMatchesBlake3(t *testing.T) {
	content := []byte("streamed content")
	hasher := NewHasher()
	digest, err := hasher.AddWithDigest("a.txt", content)
	if err != nil {
		t.Fatal(err)
	}
	if digest != blake3Digest(content) {
		t.Fatalf("AddWithDigest = %s, want %s", digest, blake3Digest(content))
	}
}

func randomManifest(n int) Manifest {
	m := make(Manifest, n)
	for range n {
		m[randomPath()] = randomDigest()
	}
	return m
}

func randomPath() string {
	parts := make([]string, rand.Intn(3)+1)
	for i := range parts {
		parts[i] = randomString(5 + rand.Intn(10))
	}
	return strings.Join(parts, "/")
}

func randomString(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}

func randomDigest() string {
	const hexChars = "0123456789abcdef"
	b := make([]byte, 64)
	for i := range b {
		b[i] = hexChars[rand.Intn(len(hexChars))]
	}
	return string(b)
}

func manifestsEqual(a, b Manifest) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func BenchmarkDiffManifests100k(b *testing.B) {
	const n = 100000
	a := make(Manifest, n)
	bMap := make(Manifest, n)
	for i := range n / 2 {
		path := "shared/file" + strconv.Itoa(i)
		digest := randomDigest()
		a[path] = digest
		bMap[path] = digest
	}
	for i := range n / 4 {
		a["a_only/file"+strconv.Itoa(i)] = randomDigest()
		bMap["b_only/file"+strconv.Itoa(i)] = randomDigest()
	}
	b.ResetTimer()
	for range b.N {
		_ = DiffManifests(a, bMap)
	}
}
