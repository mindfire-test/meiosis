package repoconfig_test

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/mindfire-test/meiosis/internal/repoconfig"
)

func writeConfig(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestProtectedRefsEmptyByDefault(t *testing.T) {
	dir := t.TempDir()
	if got := repoconfig.ProtectedRefs(dir); len(got) != 0 {
		t.Fatalf("missing config: got %v, want empty", got)
	}
	writeConfig(t, dir, "strict: true\nsecrets: warn\n")
	if got := repoconfig.ProtectedRefs(dir); len(got) != 0 {
		t.Fatalf("no protect key: got %v", got)
	}
}

func TestProtectedRefsParsesAndDedups(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "protect:\n  - refs/heads/main\n  - refs/heads/release\n  - refs/heads/main\n  - \"  \"\n")
	got := repoconfig.ProtectedRefs(dir)
	want := []string{"refs/heads/main", "refs/heads/release"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ProtectedRefs = %v, want %v", got, want)
	}
	if !repoconfig.IsProtected(dir, "refs/heads/main") {
		t.Fatal("main should be protected")
	}
	if repoconfig.IsProtected(dir, "refs/heads/feature") {
		t.Fatal("feature should not be protected")
	}
}
