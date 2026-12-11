// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Serraniel and the Sendan contributors

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The release renders this document twice and compares, so two renders of one
// release have to agree and two releases have to differ. Both halves matter:
// a constant serial number would be deterministic and useless.
func TestSerialIsDerivedFromTheRelease(t *testing.T) {
	first := serial("0.4.4", "7b68a78")
	if second := serial("0.4.4", "7b68a78"); first != second {
		t.Fatalf("same release rendered two serial numbers: %s and %s", first, second)
	}
	if other := serial("0.4.5", "7b68a78"); other == first {
		t.Fatalf("two releases share serial number %s", first)
	}
	if !strings.HasPrefix(first, "urn:uuid:") {
		t.Errorf("serial number is not a UUID URN: %s", first)
	}
	// Version 5, variant 10xx, per RFC 9562. A consumer that validates the
	// shape should accept it.
	if first[23] != '5' {
		t.Errorf("serial number is not a version 5 UUID: %s", first)
	}
	if v := first[28]; !strings.ContainsRune("89ab", rune(v)) {
		t.Errorf("serial number has the wrong variant bits: %s", first)
	}
}

func TestTimestampComesFromTheEnvironmentNotTheClock(t *testing.T) {
	stamp, err := timestamp("")
	if err != nil {
		t.Fatalf("empty SOURCE_DATE_EPOCH: %v", err)
	}
	if stamp != "1970-01-01T00:00:00Z" {
		t.Errorf("empty SOURCE_DATE_EPOCH rendered %q, want the epoch", stamp)
	}
	if _, err := timestamp("not a number"); err == nil {
		t.Error("a SOURCE_DATE_EPOCH that is not seconds was accepted")
	}
}

// The document is only worth shipping if it says what the inventory says, so
// one asset is rendered and read back.
func TestRenderCarriesTheAssetThroughToCycloneDX(t *testing.T) {
	level := 256
	inv := inventory{
		Schema: 1,
		Assets: []asset{{
			ID:                     "aes-256-gcm",
			Name:                   "AES-256-GCM",
			Primitive:              "ae",
			Family:                 "block cipher, authenticated",
			ParameterSet:           "256-bit key",
			OID:                    "2.16.840.1.101.3.4.1.46",
			ClassicalSecurityLevel: &level,
			Functions:              []string{"encrypt"},
			TrustAnchor:            true,
			Implementations: []implementation{
				{Component: "internal/crypto", Platform: "go", Source: "crypto/aes"},
			},
		}},
	}

	doc, err := build(inv, "0.4.4", "7b68a78", "0")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var round bom
	if err := json.Unmarshal(encoded, &round); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if round.BOMFormat != "CycloneDX" || round.SpecVersion != "1.6" {
		t.Errorf("rendered %s %s, want CycloneDX 1.6", round.BOMFormat, round.SpecVersion)
	}
	if len(round.Components) != 1 {
		t.Fatalf("rendered %d components, want 1", len(round.Components))
	}
	got := round.Components[0]
	if got.Type != "cryptographic-asset" {
		t.Errorf("component type is %q", got.Type)
	}
	if got.CryptoProperties.AlgorithmProperties == nil {
		t.Fatal("an algorithm rendered without algorithmProperties")
	}
	// Enumerated in the specification, so free text here would make the
	// document fail a validator that checks it.
	if env := got.CryptoProperties.AlgorithmProperties.ExecutionEnvironment; env != "software-plain-ram" {
		t.Errorf("executionEnvironment is %q, which is not one of the enumerated values", env)
	}
	anchor := false
	for _, p := range got.Properties {
		if p.Name == "sendan:trust-anchor" && p.Value == "true" {
			anchor = true
		}
	}
	if !anchor {
		t.Error("the trust-anchor property did not survive the render")
	}
}

// A protocol is not an algorithm: TLS negotiates what it negotiates, and
// claiming a parameter set for it would be a statement this project cannot make.
func TestProtocolRendersWithoutAlgorithmProperties(t *testing.T) {
	doc, err := build(inventory{Assets: []asset{{
		ID: "tls", Name: "TLS", Primitive: "other", Family: "transport protocol",
	}}}, "0.4.4", "7b68a78", "0")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if got := doc.Components[0].CryptoProperties.AssetType; got != "protocol" {
		t.Errorf("asset type is %q, want protocol", got)
	}
	if doc.Components[0].CryptoProperties.AlgorithmProperties != nil {
		t.Error("a protocol rendered algorithm properties")
	}
}

func TestVerifyReportsEvidenceThatHasMoved(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "internal", "crypto"), 0o755); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(root, "internal", "crypto", "password.go")
	if err := os.WriteFile(source, []byte("package crypto\n\nconst iterations = 4\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	inv := inventory{Assets: []asset{{
		ID: "argon2id", Name: "Argon2id", Primitive: "kdf",
		Evidence: []evidence{{File: "internal/crypto/password.go", Contains: "const iterations = 3"}},
	}}}

	failures := verify(inv, root)
	if len(failures) != 1 {
		t.Fatalf("got %d failures, want 1: %v", len(failures), failures)
	}
	if !strings.Contains(failures[0], "no longer contains") {
		t.Errorf("failure does not say what went wrong: %s", failures[0])
	}
}

func TestVerifyReportsAnUndeclaredCryptographicImport(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "thing.go")
	body := "package thing\n\nimport (\n\t_ \"crypto/des\"\n\t_ \"crypto/sha256\"\n\t_ \"strings\"\n)\n"
	if err := os.WriteFile(source, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	inv := inventory{Assets: []asset{{
		ID: "sha-256", Name: "SHA-256", Primitive: "hash",
		GoPackages:   []string{"crypto/sha256"},
		EvidenceNote: "none needed for this test",
	}}}

	failures := verify(inv, root)
	if len(failures) != 1 {
		t.Fatalf("got %d failures, want 1: %v", len(failures), failures)
	}
	if !strings.Contains(failures[0], "crypto/des") {
		t.Errorf("failure does not name the undeclared package: %s", failures[0])
	}
	if strings.Contains(strings.Join(failures, " "), "strings") {
		t.Error("a package that is not cryptographic was reported")
	}
}

// argon2id contains argon2i. Reporting the weaker function because the
// stronger one is present is how a check gets switched off.
func TestVerifyDoesNotReportATokenInsideAnother(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "web", "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	client := filepath.Join(root, "web", "src", "password.ts")
	if err := os.WriteFile(client, []byte("export const kdf = \"argon2id\";\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	inv := inventory{Assets: []asset{{
		ID: "argon2id", Name: "Argon2id", Primitive: "kdf",
		WebTokens:    []string{"argon2id"},
		EvidenceNote: "none needed for this test",
	}}}

	if failures := verify(inv, root); len(failures) != 0 {
		t.Errorf("argon2id was reported as an undeclared primitive: %v", failures)
	}
}

func TestVerifyReportsAnUndeclaredBrowserPrimitive(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "web", "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	client := filepath.Join(root, "web", "src", "keys.ts")
	if err := os.WriteFile(client, []byte("const alg = { name: \"ECDH\" };\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	inv := inventory{Assets: []asset{{
		ID: "hkdf", Name: "HKDF", Primitive: "kdf",
		WebTokens:    []string{"HKDF"},
		EvidenceNote: "none needed for this test",
	}}}

	failures := verify(inv, root)
	if len(failures) != 1 || !strings.Contains(failures[0], "ECDH") {
		t.Fatalf("an undeclared browser primitive was not reported: %v", failures)
	}
}

func TestVerifyReportsADeclaredAbsenceThatIsPresent(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "server.go")
	body := "package server\n\nvar c = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n"
	if err := os.WriteFile(source, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	inv := inventory{Assets: []asset{{
		ID: "tls", Name: "TLS", Primitive: "other",
		AbsentPatterns: []absence{{Pattern: "CurvePreferences", Note: "it would drop the hybrid group"}},
	}}}

	failures := verify(inv, root)
	if len(failures) != 1 {
		t.Fatalf("got %d failures, want 1: %v", len(failures), failures)
	}
	if !strings.Contains(failures[0], "server.go") || !strings.Contains(failures[0], "hybrid group") {
		t.Errorf("the failure does not say where or why: %s", failures[0])
	}
}

func TestADeclaredAbsenceSatisfiesTheEvidenceRequirement(t *testing.T) {
	inv := inventory{Assets: []asset{{
		ID: "tls", Name: "TLS", Primitive: "other",
		AbsentPatterns: []absence{{Pattern: "CurvePreferences", Note: "it would drop the hybrid group"}},
	}}}
	if failures := verify(inv, t.TempDir()); len(failures) != 0 {
		t.Errorf("an entry evidenced by an absence was reported: %v", failures)
	}
}

// An entry with neither evidence nor a reason for having none is how the
// inventory would rot: it would keep passing while describing nothing.
func TestVerifyRequiresEvidenceOrAReasonForItsAbsence(t *testing.T) {
	inv := inventory{Assets: []asset{{ID: "tls", Name: "TLS", Primitive: "other"}}}
	failures := verify(inv, t.TempDir())
	if len(failures) != 1 || !strings.Contains(failures[0], "evidenceNote") {
		t.Fatalf("an entry with no evidence and no explanation passed: %v", failures)
	}
}

// The inventory this repository ships has to satisfy its own checks, and the
// same call continuous integration makes is the one worth making here.
func TestTheRepositoryInventoryAgreesWithTheCode(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "crypto-inventory.json"))
	if err != nil {
		t.Fatalf("reading the inventory: %v", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var inv inventory
	if err := decoder.Decode(&inv); err != nil {
		t.Fatalf("decoding the inventory: %v", err)
	}
	if failures := verify(inv, filepath.Join("..", "..")); len(failures) != 0 {
		for _, f := range failures {
			t.Errorf("%s", f)
		}
	}
}
