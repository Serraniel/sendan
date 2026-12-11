// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Serraniel and the Sendan contributors

// Renders crypto-inventory.json as a CycloneDX 1.6 cryptographic bill of
// materials, and verifies that the inventory still describes the code.
//
// # Why a declared inventory rather than a scan
//
// A scanner tells you which packages are imported. The question a CBOM has to
// answer is which primitives are used, with which parameters, in which
// component, and which of them the trust anchor links - and no scanner knows
// that Argon2id runs at m=65536 because the browser's implementation refuses
// more, or that BLAKE2b is here because minisign's format says so. Those are
// decisions, and decisions have to be written down by whoever made them.
//
// The risk with a written inventory is that it rots. So this tool also checks
// it: -verify fails when an evidence string has moved, and when the code
// imports a cryptographic package that no entry declares. The inventory and the
// code cannot drift apart without continuous integration saying so, which is
// the only reason to trust the document at all.
//
// # Why it is deterministic, and how
//
// The release builds twice and fails if SHA256SUMS differs. This document is
// checksummed with the binaries, so it has to come out byte-identical: the
// timestamp comes from SOURCE_DATE_EPOCH, and the serial number is derived from
// the version and the commit rather than generated. Same reasoning as
// tools/go-sbom, at more length there.
//
// # What it does not claim
//
// Security levels are the published ones for the parameter set, not an
// assessment of this project. A primitive's presence here says it is used, not
// that its use is sound; that argument lives in SECURITY.md and docs/design.md.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- the inventory ---------------------------------------------------------

type evidence struct {
	File     string `json:"file"`
	Contains string `json:"contains"`
}

// absence is a property stated as something the code must *not* contain. The
// hybrid TLS group is available because nothing pins CurvePreferences, which is
// not a line of code anybody can point at: one tidy-looking
// `CurvePreferences: []tls.CurveID{tls.X25519}` would turn it off and no test
// would notice. See #399.
type absence struct {
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
}

type implementation struct {
	Component string `json:"component"`
	Platform  string `json:"platform"`
	Source    string `json:"source"`
}

type asset struct {
	ID                       string           `json:"id"`
	Name                     string           `json:"name"`
	Primitive                string           `json:"primitive"`
	Family                   string           `json:"family"`
	ParameterSet             string           `json:"parameterSet"`
	OID                      string           `json:"oid"`
	ClassicalSecurityLevel   *int             `json:"classicalSecurityLevel"`
	NISTQuantumSecurityLevel *int             `json:"nistQuantumSecurityLevel"`
	Functions                []string         `json:"functions"`
	TrustAnchor              bool             `json:"trustAnchor"`
	Shipped                  *bool            `json:"shipped"`
	Uses                     []string         `json:"uses"`
	Implementations          []implementation `json:"implementations"`
	GoPackages               []string         `json:"goPackages"`
	WebTokens                []string         `json:"webTokens"`
	Evidence                 []evidence       `json:"evidence"`
	AbsentPatterns           []absence        `json:"absentPatterns"`
	EvidenceNote             string           `json:"evidenceNote"`
	Note                     string           `json:"note"`
}

type nonPrimitive struct {
	Package string `json:"package"`
	Reason  string `json:"reason"`
}

type inventory struct {
	Schema               int            `json:"schema"`
	Comment              []string       `json:"comment"`
	Assets               []asset        `json:"assets"`
	NonPrimitivePackages []nonPrimitive `json:"nonPrimitivePackages"`
}

// ---- CycloneDX 1.6 --------------------------------------------------------

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type algorithmProperties struct {
	Primitive                string   `json:"primitive"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	ExecutionEnvironment     string   `json:"executionEnvironment,omitempty"`
	ImplementationPlatform   string   `json:"implementationPlatform,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel   *int     `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type cryptoProperties struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *algorithmProperties `json:"algorithmProperties,omitempty"`
	OID                 string               `json:"oid,omitempty"`
}

type component struct {
	Type             string           `json:"type"`
	BOMRef           string           `json:"bom-ref"`
	Name             string           `json:"name"`
	Description      string           `json:"description,omitempty"`
	CryptoProperties cryptoProperties `json:"cryptoProperties"`
	Properties       []property       `json:"properties,omitempty"`
}

type tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type metadataComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type metadata struct {
	Timestamp string            `json:"timestamp"`
	Tools     []tool            `json:"tools"`
	Component metadataComponent `json:"component"`
}

type bom struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     metadata    `json:"metadata"`
	Components   []component `json:"components"`
}

// timestamp renders SOURCE_DATE_EPOCH as the UTC instant CycloneDX wants.
// Empty means zero rather than now: a document that embeds the time it was
// produced cannot be compared between two builds of one release.
func timestamp(epoch string) (string, error) {
	if epoch == "" {
		epoch = "0"
	}
	seconds, err := strconv.ParseInt(epoch, 10, 64)
	if err != nil {
		return "", fmt.Errorf("SOURCE_DATE_EPOCH=%q is not a number of seconds: %w", epoch, err)
	}
	return time.Unix(seconds, 0).UTC().Format(time.RFC3339), nil
}

// serial derives the document's serial number from the release it describes.
// CycloneDX wants a UUID URN; a random one would differ between the two builds
// the release compares, so this is a name-based identifier in the shape of a
// version 5 UUID, which is what RFC 9562 §5.5 asks for.
func serial(version, commit string) string {
	sum := sha256.Sum256([]byte("sendan/cbom/" + version + "/" + commit))
	var id [16]byte
	copy(id[:], sum[:16])
	id[6] = (id[6] & 0x0f) | 0x50
	id[8] = (id[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16])
}

func platforms(a asset) (environments, implementations string) {
	var env, impl []string
	for _, i := range a.Implementations {
		env = append(env, i.Component)
		impl = append(impl, i.Platform)
	}
	return strings.Join(env, ", "), strings.Join(dedupe(impl), ", ")
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func build(inv inventory, version, commit, epoch string) (bom, error) {
	stamp, err := timestamp(epoch)
	if err != nil {
		return bom{}, err
	}

	assets := make([]asset, len(inv.Assets))
	copy(assets, inv.Assets)
	sort.Slice(assets, func(i, j int) bool { return assets[i].ID < assets[j].ID })

	components := make([]component, 0, len(assets))
	for _, a := range assets {
		assetType := "algorithm"
		var algorithm *algorithmProperties
		env, impl := platforms(a)
		if a.Primitive == "other" {
			// CycloneDX models a protocol as its own asset type, and TLS is a
			// protocol rather than an algorithm: what it negotiates is not ours
			// to state.
			assetType = "protocol"
		} else {
			algorithm = &algorithmProperties{
				Primitive:              a.Primitive,
				ParameterSetIdentifier: a.ParameterSet,
				// Both of these are enumerations in the specification, not free
				// text, so the components and platforms go in properties below
				// and these carry the only values that are true of everything
				// here: ordinary software, no accelerator, no fixed platform.
				ExecutionEnvironment:     "software-plain-ram",
				ImplementationPlatform:   "generic",
				CryptoFunctions:          a.Functions,
				ClassicalSecurityLevel:   a.ClassicalSecurityLevel,
				NISTQuantumSecurityLevel: a.NISTQuantumSecurityLevel,
			}
		}

		properties := []property{
			{Name: "sendan:family", Value: a.Family},
			{Name: "sendan:components", Value: env},
			{Name: "sendan:platforms", Value: impl},
			{Name: "sendan:trust-anchor", Value: strconv.FormatBool(a.TrustAnchor)},
		}
		if a.Shipped != nil {
			properties = append(properties, property{
				Name: "sendan:shipped", Value: strconv.FormatBool(*a.Shipped),
			})
		}
		for _, u := range a.Uses {
			properties = append(properties, property{Name: "sendan:use", Value: u})
		}
		for _, i := range a.Implementations {
			properties = append(properties, property{
				Name:  "sendan:implementation",
				Value: i.Component + " (" + i.Platform + "): " + i.Source,
			})
		}
		if a.Note != "" {
			properties = append(properties, property{Name: "sendan:note", Value: a.Note})
		}

		components = append(components, component{
			Type:        "cryptographic-asset",
			BOMRef:      a.ID,
			Name:        a.Name,
			Description: a.Family,
			CryptoProperties: cryptoProperties{
				AssetType:           assetType,
				AlgorithmProperties: algorithm,
				OID:                 a.OID,
			},
			Properties: properties,
		})
	}

	return bom{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: serial(version, commit),
		Version:      1,
		Metadata: metadata{
			Timestamp: stamp,
			Tools:     []tool{{Name: "sendan tools/cbom", Version: version}},
			Component: metadataComponent{Type: "application", Name: "sendan", Version: version},
		},
		Components: components,
	}, nil
}

// ---- verification ---------------------------------------------------------

// cryptoImport reports whether an import path is one this inventory has to
// account for. Everything a primitive could arrive through, and nothing else:
// the point is to notice a new one, so the test is on the package namespace
// rather than on a list of known algorithms.
func cryptoImport(path string) bool {
	switch {
	case path == "crypto" || strings.HasPrefix(path, "crypto/"):
		return true
	case strings.HasPrefix(path, "golang.org/x/crypto/"):
		return true
	case strings.HasPrefix(path, "filippo.io/"):
		return true
	case strings.HasPrefix(path, "github.com/cloudflare/circl/"):
		return true
	}
	return false
}

// webAlgorithms are the names a browser implementation would have to use. A
// token found in the client and absent from the inventory is the finding; the
// weak and the unused are listed too, because "nobody added SHA-1" is a
// property worth keeping rather than assuming.
var webAlgorithms = []string{
	"AES-GCM", "AES-CBC", "AES-CTR", "AES-KW",
	"RSA-OAEP", "RSASSA-PKCS1-v1_5", "RSA-PSS",
	"ECDSA", "ECDH", "Ed25519", "X25519",
	"HMAC", "HKDF", "PBKDF2",
	"SHA-1", "SHA-256", "SHA-384", "SHA-512",
	"argon2id", "argon2i", "argon2d", "scrypt",
	"blake2b", "blake3",
	"getRandomValues",
}

func skipDir(name string) bool {
	switch name {
	case ".git", "node_modules", ".svelte-kit", "dist", "build", "testdata":
		return true
	}
	return false
}

func walk(root string, suffixes []string, visit func(path string, body []byte) error) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDir(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		matched := false
		for _, s := range suffixes {
			if strings.HasSuffix(path, s) {
				matched = true
				break
			}
		}
		if !matched {
			return nil
		}
		//nolint:gosec // G304: a path WalkDir produced from this repository.
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return visit(path, body)
	})
}

func verify(inv inventory, root string) []string {
	var failures []string

	// 1. Every evidence string is still where the inventory says it is. This is
	//    what catches a changed parameter: the Argon2id cost appears in the
	//    inventory and in password.go, and moving one without the other fails.
	for _, a := range inv.Assets {
		if len(a.Evidence) == 0 && len(a.AbsentPatterns) == 0 && a.EvidenceNote == "" {
			failures = append(failures, fmt.Sprintf(
				"%s: no evidence and no evidenceNote saying why", a.ID))
			continue
		}
		for _, e := range a.Evidence {
			//nolint:gosec // G304: a path from the inventory this repository ships.
			body, err := os.ReadFile(filepath.Join(root, e.File))
			if err != nil {
				failures = append(failures, fmt.Sprintf("%s: %v", a.ID, err))
				continue
			}
			if !strings.Contains(string(body), e.Contains) {
				failures = append(failures, fmt.Sprintf(
					"%s: %s no longer contains %q", a.ID, e.File, e.Contains))
			}
		}
	}

	fset := token.NewFileSet()

	// 1b. Every declared absence is still absent.
	for _, a := range inv.Assets {
		for _, want := range a.AbsentPatterns {
			found := map[string]bool{}
			err := walk(root, []string{".go"}, func(path string, body []byte) error {
				// Identifiers rather than text. A property stated as an absence
				// still has to be explainable in a comment, and this check runs
				// over its own explanation - and over this package, which names
				// the pattern in order to look for it. An AST walk sees the
				// field and not the prose about it.
				parsed, err := parser.ParseFile(fset, path, body, parser.SkipObjectResolution)
				if err != nil {
					return nil
				}
				ast.Inspect(parsed, func(n ast.Node) bool {
					if ident, ok := n.(*ast.Ident); ok && ident.Name == want.Pattern {
						rel, _ := filepath.Rel(root, path)
						found[rel] = true
					}
					return true
				})
				return nil
			})
			if err != nil {
				failures = append(failures, fmt.Sprintf("%s: %v", a.ID, err))
				continue
			}
			if len(found) > 0 {
				var where []string
				for f := range found {
					where = append(where, f)
				}
				sort.Strings(where)
				failures = append(failures, fmt.Sprintf(
					"%s: %s appears in %s, and the inventory says it does not: %s",
					a.ID, want.Pattern, strings.Join(where, ", "), want.Note))
			}
		}
	}

	// 2. Nothing cryptographic is imported that no entry declares.
	declared := map[string]string{}
	for _, a := range inv.Assets {
		for _, p := range a.GoPackages {
			declared[p] = a.ID
		}
	}
	for _, n := range inv.NonPrimitivePackages {
		declared[n.Package] = "non-primitive"
	}

	undeclared := map[string][]string{}
	err := walk(root, []string{".go"}, func(path string, body []byte) error {
		file, err := parser.ParseFile(fset, path, body, parser.ImportsOnly)
		if err != nil {
			// A file that does not parse is the compiler's problem, not this
			// check's; saying so once is more useful than failing here.
			return nil
		}
		for _, spec := range file.Imports {
			imported, err := strconv.Unquote(spec.Path.Value)
			if err != nil || !cryptoImport(imported) {
				continue
			}
			if _, ok := declared[imported]; !ok {
				rel, _ := filepath.Rel(root, path)
				undeclared[imported] = append(undeclared[imported], rel)
			}
		}
		return nil
	})
	if err != nil {
		failures = append(failures, fmt.Sprintf("walking Go sources: %v", err))
	}
	for _, path := range sortedKeys(undeclared) {
		failures = append(failures, fmt.Sprintf(
			"%s is imported by %s and declared by no inventory entry",
			path, strings.Join(dedupe(undeclared[path]), ", ")))
	}

	// 3. The same question for the browser, where the algorithm is a string
	//    rather than an import.
	declaredWeb := map[string]bool{}
	for _, a := range inv.Assets {
		for _, t := range a.WebTokens {
			declaredWeb[t] = true
		}
	}
	foundWeb := map[string][]string{}
	err = walk(filepath.Join(root, "web", "src"), []string{".ts", ".svelte"},
		func(path string, body []byte) error {
			text := string(body)
			for _, name := range webAlgorithms {
				if declaredWeb[name] || !names(name).MatchString(text) {
					continue
				}
				rel, _ := filepath.Rel(root, path)
				foundWeb[name] = append(foundWeb[name], rel)
			}
			return nil
		})
	if err != nil && !os.IsNotExist(err) {
		failures = append(failures, fmt.Sprintf("walking the web client: %v", err))
	}
	for _, name := range sortedKeys(foundWeb) {
		failures = append(failures, fmt.Sprintf(
			"the web client names %s in %s, and no inventory entry declares it",
			name, strings.Join(dedupe(foundWeb[name]), ", ")))
	}

	return failures
}

// names matches a token on its own rather than inside another: argon2id
// contains argon2i, and reporting the weaker function because the stronger one
// is present would teach everyone to ignore this check.
func names(token string) *regexp.Regexp {
	patterns.Lock()
	defer patterns.Unlock()
	if compiled, ok := patterns.byToken[token]; ok {
		return compiled
	}
	compiled := regexp.MustCompile(`(?i)(^|[^\w-])` + regexp.QuoteMeta(token) + `($|[^\w-])`)
	patterns.byToken[token] = compiled
	return compiled
}

var patterns = struct {
	sync.Mutex
	byToken map[string]*regexp.Regexp
}{byToken: map[string]*regexp.Regexp{}}

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ---- main -----------------------------------------------------------------

func main() {
	var (
		path    = flag.String("inventory", "crypto-inventory.json", "the declared inventory")
		root    = flag.String("root", ".", "repository root, for -verify")
		version = flag.String("version", "", "release version")
		commit  = flag.String("commit", "", "release commit")
		out     = flag.String("out", "", "write the document here instead of stdout")
		check   = flag.Bool("verify", false, "check the inventory against the code and exit")
	)
	flag.Parse()

	body, err := os.ReadFile(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cbom: %v\n", err)
		os.Exit(1)
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var inv inventory
	if err := decoder.Decode(&inv); err != nil {
		fmt.Fprintf(os.Stderr, "cbom: %s: %v\n", *path, err)
		os.Exit(1)
	}

	if *check {
		failures := verify(inv, *root)
		for _, f := range failures {
			fmt.Printf("%s\n", f)
		}
		if len(failures) > 0 {
			noun := "disagreements"
			if len(failures) == 1 {
				noun = "disagreement"
			}
			fmt.Printf("\ncrypto inventory: %d %s with the code.\n", len(failures), noun)
			os.Exit(1)
		}
		anchored := 0
		for _, a := range inv.Assets {
			if a.TrustAnchor {
				anchored++
			}
		}
		fmt.Printf("crypto inventory: %d assets, %d of them in the trust anchor, all accounted for.\n",
			len(inv.Assets), anchored)
		return
	}

	doc, err := build(inv, *version, *commit, os.Getenv("SOURCE_DATE_EPOCH"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "cbom: %v\n", err)
		os.Exit(1)
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "cbom: %v\n", err)
		os.Exit(1)
	}
	encoded = append(encoded, '\n')

	if *out == "" {
		if _, err := os.Stdout.Write(encoded); err != nil {
			fmt.Fprintf(os.Stderr, "cbom: %v\n", err)
			os.Exit(1)
		}
		return
	}
	//nolint:gosec // G306: a published bill of materials, deliberately not private.
	if err := os.WriteFile(*out, encoded, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "cbom: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("%d cryptographic assets written to %s\n", len(doc.Components), *out)
}
