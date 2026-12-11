// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Serraniel and the Sendan contributors

package client

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Serraniel/sendan/internal/crypto"
)

// The version decision, including the two cases that cannot be reached while
// only one version exists. Testing the retirement path now rather than on the
// day it is needed is the point of #396: the mechanism is supposed to be
// already proven when something has to be retired under time pressure.
func TestWhichVersionsAreOpened(t *testing.T) {
	const current = crypto.SchemeVersion

	cases := []struct {
		name          string
		version       int
		endpoints     string
		minimum       int
		acceptRetired bool
		want          error
	}{
		{"the current version", current, "", current, false, nil},
		{"a version from the future", current + 1, "", current, false, ErrFutureScheme},
		{"a version that was retired", 1, "", 2, false, ErrRetiredScheme},
		{"a retired version, asked for anyway", 1, "", 2, true, nil},
		{"a future version is refused even with the escape hatch", current + 1, "", current, true, ErrFutureScheme},
		{"an instance too old to state one", 0, "", current, false, nil},
		{"a compatibility upload, which this specification does not version", 0, "compatibility", 2, false, nil},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := acceptable(c.version, c.endpoints, c.minimum, c.acceptRetired)
			switch {
			case c.want == nil && err != nil:
				t.Fatalf("refused: %v", err)
			case c.want != nil && !errors.Is(err, c.want):
				t.Fatalf("error is %v, want %v", err, c.want)
			}
		})
	}
}

// The escape hatch must not become a way round a version this client cannot
// implement. Accepting a retired format means opening something whose
// primitives are known; accepting a future one would mean guessing at labels
// that do not exist here, which cannot succeed and must not be attempted.
func TestTheEscapeHatchDoesNotReachForward(t *testing.T) {
	err := acceptable(crypto.SchemeVersion+1, "", crypto.SchemeVersion, true)
	if !errors.Is(err, ErrFutureScheme) {
		t.Fatalf("a future version with the escape hatch set gave %v", err)
	}
}

// What the refusal must not be mistaken for.
//
// A wrong password and a damaged container are reported identically so that
// nobody can confirm a guess (spec §13 invariant 5). A version mismatch is not
// part of that pair: it is public, and reporting it as a password failure would
// tell somebody with an out-of-date client to doubt their password.
func TestAVersionRefusalIsNeitherAPasswordNorDamage(t *testing.T) {
	for _, err := range []error{
		acceptable(crypto.SchemeVersion+1, "", crypto.SchemeVersion, false),
		acceptable(1, "", 2, false),
	} {
		if errors.Is(err, ErrPassword) || errors.Is(err, ErrDamaged) {
			t.Errorf("%v is reported as a password or damage failure", err)
		}
	}
}

// The check has to be reached by Describe, not merely exist. A version the
// client cannot implement must stop it before any key material is touched, so
// the refusal happens where there is still something useful to say.
func TestDescribeRefusesAVersionItCannotImplement(t *testing.T) {
	body := fmt.Sprintf(`{
		"id": "AAAABBBBCCCCDDDDEEEEFF",
		"wrappedFileKey": %q, "wrapNonce": %q,
		"metadataEnvelope": %q, "metadataNonce": %q,
		"passwordRequired": false,
		"schemeVersion": %d
	}`,
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 48)),
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 12)),
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 64)),
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{4}, 12)),
		crypto.SchemeVersion+1)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	c := &Client{Origin: server.URL}
	if _, err := c.Describe(t.Context(), "AAAABBBBCCCCDDDDEEEEFF"); !errors.Is(err, ErrFutureScheme) {
		t.Fatalf("Describe gave %v, want ErrFutureScheme", err)
	}
}
