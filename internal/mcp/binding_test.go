package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mindfire-test/meiosis/internal/graph"
	"github.com/mindfire-test/meiosis/internal/identity"
	"github.com/mindfire-test/meiosis/pkg/crypto"
	specv1 "github.com/mindfire-test/meiosis/pkg/spec/v1"
	"github.com/mindfire-test/meiosis/pkg/storage"
	"github.com/mindfire-test/meiosis/pkg/storage/sqlite"
)

// enforcingServer returns a test server with token enforcement on, plus the
// issuer's key pair.
func enforcingServer(t *testing.T) (*Server, crypto.KeyPair) {
	t.Helper()
	backend, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	agent, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(graph.NewStore(backend), "agent:impl-3", agent.PrivateKey)
	s.IssuerKey = issuer.PublicKey
	testBackends[s] = backend
	return s, issuer
}

// testBackends maps a test server to the storage backend it was built on.
var testBackends = map[*Server]storage.Store{}

func backendOf(s *Server) storage.Store { return testBackends[s] }

func issueToken(t *testing.T, issuer crypto.KeyPair, principal, intent string) json.RawMessage {
	t.Helper()
	token, err := identity.Issue(identity.IssueParams{
		Principal: principal,
		Intent:    intent,
		IssuedBy:  "human:lakin",
		Scope:     specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce},
	}, issuer.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := identity.Encode(token)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func createIntent(t *testing.T, s *Server, token json.RawMessage) string {
	t.Helper()
	args := `{"repo":"r","title":"t","goal":"g","acceptance":[{"text":"a"}],"scope":{"allow":["src/**"],"mode":"enforce"},"capability_token":` + string(token) + `}`
	out, err := handleIntentCreate(context.Background(), s, json.RawMessage(args))
	if err != nil {
		t.Fatalf("intent_create error = %v", err)
	}
	return out.(specv1.Intent).ID
}

func checkPath(s *Server, intentID string, token json.RawMessage) error {
	args := `{"intent":"` + intentID + `","path":"src/a.go","capability_token":` + string(token) + `}`
	_, err := handleIntentCheckPath(context.Background(), s, json.RawMessage(args))
	return err
}

func TestTokenBoundToOneIntentIsRefusedOnAnother(t *testing.T) {
	s, issuer := enforcingServer(t)
	repoToken := issueToken(t, issuer, s.Principal, specv1.CapabilityTokenAnyIntent)
	intentA := createIntent(t, s, repoToken)
	intentB := createIntent(t, s, issuerTokenWithTitle(t, s, issuer))

	boundToA := issueToken(t, issuer, s.Principal, intentA)
	if err := checkPath(s, intentA, boundToA); err != nil {
		t.Fatalf("token bound to A on A: %v", err)
	}
	err := checkPath(s, intentB, boundToA)
	if err == nil || !strings.Contains(err.Error(), "different intent") {
		t.Fatalf("token bound to A on B: err = %v, want intent mismatch", err)
	}
	if err := checkPath(s, intentB, repoToken); err != nil {
		t.Fatalf("repo-level token on B: %v", err)
	}
}

// issuerTokenWithTitle creates a second, distinct intent so two intent IDs exist.
func issuerTokenWithTitle(t *testing.T, s *Server, issuer crypto.KeyPair) json.RawMessage {
	t.Helper()
	token := issueToken(t, issuer, s.Principal, specv1.CapabilityTokenAnyIntent)
	args := `{"repo":"r2","title":"other","goal":"g","acceptance":[{"text":"a"}],"scope":{"allow":["src/**"],"mode":"enforce"},"capability_token":` + string(token) + `}`
	if _, err := handleIntentCreate(context.Background(), s, json.RawMessage(args)); err != nil {
		t.Fatal(err)
	}
	return token
}

func TestIntentBoundTokenCannotCreateIntents(t *testing.T) {
	s, issuer := enforcingServer(t)
	bound := issueToken(t, issuer, s.Principal, "int_"+strings.Repeat("d", 52))
	args := `{"repo":"r","title":"t","goal":"g","acceptance":[{"text":"a"}],"scope":{"allow":["**"],"mode":"enforce"},"capability_token":` + string(bound) + `}`
	if _, err := handleIntentCreate(context.Background(), s, json.RawMessage(args)); err == nil {
		t.Fatal("intent_create accepted a token bound to a specific intent")
	}
}

func TestTokenIssuedToAnotherPrincipalIsRefused(t *testing.T) {
	s, issuer := enforcingServer(t)
	foreign := issueToken(t, issuer, "agent:someone-else", specv1.CapabilityTokenAnyIntent)
	args := `{"repo":"r","title":"t","goal":"g","acceptance":[{"text":"a"}],"scope":{"allow":["**"],"mode":"enforce"},"capability_token":` + string(foreign) + `}`
	if _, err := handleIntentCreate(context.Background(), s, json.RawMessage(args)); err == nil {
		t.Fatal("intent_create accepted a token issued to a different principal")
	}
}

func TestEvidenceSubmitHonoursTokenIntentBinding(t *testing.T) {
	s, issuer := enforcingServer(t)
	attempt := putAttempt(t, s, "agent:other-author")
	submit := func(token json.RawMessage) error {
		args := `{"attempt":"` + attempt.ID + `","world":"0000000000000000000000000000000000000000000000000000000000000001","kind":"test-run","outcome":"pass","payload":{"ok":true},"capability_token":` + string(token) + `}`
		_, err := handleEvidenceSubmit(context.Background(), s, json.RawMessage(args))
		return err
	}
	if err := submit(issueToken(t, issuer, s.Principal, "int_"+strings.Repeat("e", 52))); err == nil {
		t.Fatal("evidence_submit accepted a token bound to a different intent than the attempt's")
	}
	if err := submit(issueToken(t, issuer, s.Principal, attempt.Intent)); err != nil {
		t.Fatalf("evidence_submit with a token bound to the attempt's intent: %v", err)
	}
}

func TestRevokedTokenIsRefusedAcrossStoreInstances(t *testing.T) {
	s, issuer := enforcingServer(t)
	s.Revocation = identity.NewStoreRevocationList(backendOf(s))
	encoded := issueToken(t, issuer, s.Principal, specv1.CapabilityTokenAnyIntent)
	id := createIntent(t, s, encoded)

	token, err := identity.Decode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	// Revoke through a separately constructed list over the same backend, as
	// the CLI does while the daemon is running.
	if err := identity.NewStoreRevocationList(backendOf(s)).Revoke(context.Background(), token.ID); err != nil {
		t.Fatal(err)
	}
	if err := checkPath(s, id, encoded); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked token: err = %v, want revoked", err)
	}
}

func mustIssue(t *testing.T, issuer crypto.KeyPair, principal, intent string, scope specv1.Scope) json.RawMessage {
	t.Helper()
	token, err := identity.Issue(identity.IssueParams{Principal: principal, Intent: intent, IssuedBy: "human:lakin", Scope: scope}, issuer.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := identity.Encode(token)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestEvidenceFootprintAllowsDependenciesOutsideWriteScopeAndRejectsBadSyntax(t *testing.T) {
	s, issuer := enforcingServer(t)

	// Grant repo-level intent creation only to set up a write-restricted intent,
	// then act with a token narrowed to src/** (denying src/secret/**).
	repoTok := issueToken(t, issuer, s.Principal, specv1.CapabilityTokenAnyIntent)
	intentArgs := `{"repo":"r","title":"auth fix","goal":"g","acceptance":[{"text":"tests pass"}],"scope":{"allow":["src/**"],"deny":["src/secret/**"],"mode":"enforce"},"capability_token":` + string(repoTok) + `}`
	created, err := handleIntentCreate(context.Background(), s, json.RawMessage(intentArgs))
	if err != nil {
		t.Fatalf("intent_create: %v", err)
	}
	intentID := created.(specv1.Intent).ID

	narrowBytes := mustIssue(t, issuer, s.Principal, intentID, specv1.Scope{
		Allow: []string{"src/**"},
		Deny:  []string{"src/secret/**"},
		Mode:  specv1.ScopeModeEnforce,
	})
	tok := tokenArg(t, narrowBytes)

	opened := mustCall(t, s, "attempt_open", map[string]any{"intent": intentID, "capability_token": tok})
	attemptID := opened["id"].(string)

	// 1. Write-scope enforcement and intent_check_path scope checks remain intact.
	for _, outOfScope := range []string{"pkg/crypto/hash.go", "docs/readme.md", "src/secret/key.pem"} {
		if _, errText := call(t, s, "attempt_write", map[string]any{
			"attempt":          attemptID,
			"path":             outOfScope,
			"content":          "x",
			"capability_token": tok,
		}); errText == "" {
			t.Errorf("attempt_write accepted out-of-scope path %q", outOfScope)
		}
		if _, errText := call(t, s, "intent_check_path", map[string]any{
			"intent":           intentID,
			"path":             outOfScope,
			"capability_token": tok,
		}); errText == "" {
			t.Errorf("intent_check_path accepted out-of-scope path %q", outOfScope)
		}
	}

	// Commit an in-scope file so a real world exists.
	mustCall(t, s, "attempt_write", map[string]any{
		"attempt":          attemptID,
		"path":             "src/login.go",
		"content":          "package src\n",
		"capability_token": tok,
	})
	world := mustCall(t, s, "attempt_commit", map[string]any{"attempt": attemptID, "capability_token": tok})["world"].(string)

	// 2. Agents CAN submit and ingest evidence declaring dependencies outside their write scope.
	sub := mustCall(t, s, "evidence_submit", map[string]any{
		"attempt":          attemptID,
		"world":            world,
		"kind":             "test-run",
		"outcome":          "pass",
		"footprint":        []string{"pkg/crypto/hash.go", "pkg/crypto/**", "shared/config.yaml", "src/login.go"},
		"payload":          map[string]any{"passed": 2},
		"capability_token": tok,
	})
	if fp, _ := sub["footprint"].([]any); len(fp) != 3 {
		t.Fatalf("normalized footprint = %v, want 3 entries (pkg/crypto/**, shared/config.yaml, src/login.go)", sub["footprint"])
	}

	ing := mustCall(t, s, "evidence_ingest", map[string]any{
		"attempt":          attemptID,
		"world":            world,
		"report":           report(t, "junit_pass.xml"),
		"footprint":        []string{"pkg/crypto/**"},
		"capability_token": tok,
	})
	ingEv := ing["evidence"].(map[string]any)
	if fp, _ := ingEv["footprint"].([]any); len(fp) != 1 || fp[0] != "pkg/crypto/**" {
		t.Fatalf("ingested footprint = %v, want [pkg/crypto/**]", ingEv["footprint"])
	}

	// 3. Invalid footprint syntax must be rejected on both tools.
	for _, bad := range []string{"../outside.go", "/etc/passwd", "sym:pkg.Verify", "src/[unclosed"} {
		if _, errText := call(t, s, "evidence_submit", map[string]any{
			"attempt":          attemptID,
			"world":            world,
			"kind":             "test-run",
			"outcome":          "pass",
			"footprint":        []string{bad},
			"payload":          map[string]any{"passed": 1},
			"capability_token": tok,
		}); !strings.Contains(errText, "invalid footprint") {
			t.Errorf("evidence_submit accepted/misreported bad footprint %q: %q", bad, errText)
		}
		if _, errText := call(t, s, "evidence_ingest", map[string]any{
			"attempt":          attemptID,
			"world":            world,
			"report":           report(t, "junit_pass.xml"),
			"footprint":        []string{bad},
			"capability_token": tok,
		}); !strings.Contains(errText, "invalid footprint") {
			t.Errorf("evidence_ingest accepted/misreported bad footprint %q: %q", bad, errText)
		}
	}

	// 4. Operation restriction on capability tokens still blocks evidence_submit.
	readOnlyTok, err := identity.Issue(identity.IssueParams{
		Principal:  s.Principal,
		Intent:     intentID,
		IssuedBy:   "human:lakin",
		Scope:      specv1.Scope{Allow: []string{"**"}, Mode: specv1.ScopeModeEnforce},
		Operations: []string{"evidence_query"},
	}, issuer.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	readOnlyRaw, err := identity.Encode(readOnlyTok)
	if err != nil {
		t.Fatal(err)
	}
	if _, errText := call(t, s, "evidence_submit", map[string]any{
		"attempt":          attemptID,
		"world":            world,
		"kind":             "test-run",
		"outcome":          "pass",
		"footprint":        []string{"pkg/crypto/**"},
		"payload":          map[string]any{"passed": 1},
		"capability_token": tokenArg(t, readOnlyRaw),
	}); !strings.Contains(errText, "does not permit this operation") {
		t.Errorf("read-only token allowed evidence_submit: %q", errText)
	}
}
