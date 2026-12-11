# Security Policy

## Reporting a vulnerability

**Please report privately. Do not open a public issue.**

Either channel is acceptable:

- **GitHub private vulnerability reporting** —
  [report a vulnerability](https://github.com/Serraniel/sendan/security/advisories/new).
- **Email** — <mail@serraniel.dev>, for researchers who prefer not to use GitHub.
  Encrypted mail is welcome and preferred for anything sensitive.

### PGP

```
B589 0C67 9CA1 66FE B2EC  94AB 3690 B4E7 3645 25D3
```

```sh
gpg --keyserver keyserver.ubuntu.com \
    --recv-keys B5890C679CA166FEB2EC94AB3690B4E7364525D3
```

Please verify the fingerprint against a second source before relying on it.

Please include enough detail to reproduce: the affected version or commit, the
component (server, web client, or CLI), and a proof of concept where available.

Reports are acknowledged within **7 days**. Sendan is maintained by a single
person outside of working hours; remediation timelines will reflect that. If no
acknowledgement is received within 7 days, please escalate by contacting the
maintainer publicly **without disclosing details**.

Reporters are free to publish on their own timeline. A 90-day disclosure period
is considered reasonable and will not be contested. There is no bug bounty
programme. Reporters are credited in the resulting advisory unless they request
otherwise.

## Supported versions

> [!IMPORTANT]
> **Sendan is beta. What this document describes is implemented; none of it has
> been independently audited.**
>
> The supported version is the latest release. Fixes go into the next release
> from the current line; there are no backports to earlier 0.x versions, and an
> instance is expected to move forward rather than be maintained where it is.
>
> No independent review of the cryptographic design or of this implementation
> has taken place. That is the limit on what Sendan is ready for, and it is a
> statement about review rather than about how much is built.

### There is no declared support period

Deliberately, and stated rather than left to be inferred.

Sendan is maintained by one person outside working hours. A date here would be
a number chosen to look reassuring, and a support commitment that is not kept
is worse than an absent one — it is the difference between an organisation
knowing it carries a risk and believing somebody else carries it.

So, plainly: **no end-of-support date is promised, and none should be relied
upon.** If you need a guaranteed window, it has to come from a commercial
arrangement or from your own organisation taking the maintenance on. The
licence permits the second without asking anyone, which is most of the point of
the licence.

What is true instead, and durable:

| | |
|---|---|
| Published releases stay published | every release, its checksums and its signatures remain on the releases page. Nothing is withdrawn to force an upgrade |
| Security fixes go to the newest release | within the limits above, and are disclosed as advisories once an update exists |
| The source cannot be taken away | AGPL-3.0-or-later. A fork is always available to you, and the build is reproducible, so a fork can verify what it inherited |
| Abandonment will be announced | if this project stops being maintained, the repository will be **archived** and say so in the README and here. It will not be left looking active |

An organisation assessing Sendan against the EU Cyber Resilience Act or a
similar regime should read [`docs/compliance.md`](docs/compliance.md), which
sets out what this project provides as evidence, which obligations fall on the
operator rather than on this project, and where the gaps are.

## Threat model

Understanding what Sendan does and does not defend against matters more than any
individual bug report.

### What Sendan is designed to resist

- **A server operator reading your files.** Content, filename, MIME type, and
  size are encrypted client-side. The server sees ciphertext and an opaque
  metadata envelope.
- **A database or storage compromise.** The same holds for anyone who steals the
  disk or the database — the decryption key never reaches the server.
- **Link secrets appearing in logs.** The secret lives in the URL fragment,
  which browsers never send to the server, combined with
  `Referrer-Policy: no-referrer`.
- **Someone holding the link but not the password.** A password contributes to
  the key-wrapping key, so it is enforced cryptographically rather than by
  server-side policy. Even the operator cannot bypass it.
- **Data surviving expiry.** Expired uploads are hard-deleted, with no
  soft-delete rows, no tombstones, and no identifiers retained in logs.
- **A cold copy of the database**, if an operator configures a master key. The
  per-file at-rest keys are then stored wrapped, so a backup, a volume snapshot
  or a decommissioned disk carries nothing that opens a blob. Off by default,
  because losing that key makes every upload unrecoverable.
  [`docs/configuration.md`](docs/configuration.md) has the procedure. This is
  defence in depth below the content guarantee, which rests on the link secret
  and is unchanged either way — and it does nothing against a live host, where
  the key is in memory by definition.

### What Sendan cannot protect you from

> [!IMPORTANT]
> **A malicious operator can deliver modified client code.** This is not a defect
> in Sendan; it is a structural property of every browser-delivered end-to-end
> encrypted application. The server delivers the code that performs the
> encryption, so an operator seeking the key can extract it from the page before
> encryption occurs.
>
> **What you can do today: run the instance yourself.** Sendan is self-hosted,
> and an operator who is you is not an adversary. That is a complete answer for
> your own files and no answer at all for a file somebody sends you from an
> instance you do not control.
>
> **For that case, use the command line client instead of a browser.** It sends
> and receives, and using it means never executing the instance's code — which is
> the whole of this problem. See **Verifying the command line client** below for
> how to check the binary you have is the one that was published.
>
> **Checking that a browser is being served the published client is separate,
> and can be done today.** Three parts, all in this repository:
>
> | Part | State |
> |---|---|
> | A digest manifest of every file in the published client | **done** — published with each release ([#102](https://github.com/Serraniel/sendan/issues/102)) |
> | `sendan verify <url>`, which fetches what an instance serves and compares | **done** — see **Verifying an instance** below ([#103](https://github.com/Serraniel/sendan/issues/103)) |
> | A signature over that manifest | **done** — see **Verifying the manifest by hand** below ([#104](https://github.com/Serraniel/sendan/issues/104)) |
>
> `sendan verify` refuses to use a manifest it cannot authenticate, so replacing
> the manifest on the releases page no longer changes what an instance is checked
> against — it produces a refusal instead. `docs/design.md` §7.1 sets out what
> the mechanism does and does not establish, notably that it cannot detect a
> backdoor served only to a chosen victim.

Also out of scope:

- **Losing the browser that made an upload.** The web client can keep a list of
  what this browser sent, holding the whole link — secret included — and the
  owner token in IndexedDB, because the instance has no account and cannot know
  which uploads are yours. Two consequences follow, and the interface states
  both before the first record is written: anybody who can read that browser
  profile can open those files, and clearing site data destroys the list with
  **no way to recover it**. The instance holds neither the key that opens a file
  nor a token that removes it, which is the same property that stops the
  operator reading them.

  The only other thing kept in the browser is which theme to display, under one
  key beside the list's acknowledgement flag. It is a fact about the browser
  rather than about any upload, it is never sent to the instance, and clearing
  it changes nothing but the colours.

  The list can be exported to a file, which is the only copy that survives the
  browser. It carries the same secrets the list does — every link and every
  owner token — so it is encrypted under a passphrase chosen at the time, using
  the Argon2id parameters fixed in §4 of `docs/spec/wire-format-v1.md`; no
  unencrypted form is written. That moves the exposure rather than removing it:
  the export is the copy that ends up in cloud storage and on memory sticks,
  and its passphrase is all that stands behind it. Losing that passphrase is not recoverable either, for the
  same reason as everything else here.

- **Anyone you gave the link to.** The link *is* the credential. Sendan has no
  way to distinguish an intended recipient from someone who read over their
  shoulder.
- **A compromised endpoint.** Malware on the sender's or recipient's machine
  defeats client-side encryption entirely.
- **Traffic analysis.** Sendan does not hide upload times, the fact that you are
  using it, or the size of a file. The *metadata envelope* is padded, so the
  filename and media type do not leak their lengths, and the metadata endpoint
  deliberately omits the size for the same reason — but stored ciphertext is
  proportional to the file, so anyone who can observe a transfer or measure a
  response can infer roughly how large it is. Content padding is not
  implemented.
- **Third-party client compatibility mode**, when enabled, uses that protocol's
  weaker password model for interoperability. Setting a password there replaces
  the key the **server** checks a downloader against; it does not change the key
  that decrypts the content, which is derived from the link secret and is the
  same with or without a password. So an operator can serve such a file to
  anybody, password or not.

  Sendan's own model derives part of the key-wrapping key from the password, so
  an instance holding every byte it stores still cannot open a protected upload.

  Uploads made through those endpoints are therefore **less secure** than native
  ones, and are marked as such: the metadata endpoint reports which protocol
  produced an upload, and the transparency card names it with the reason beside
  it rather than in a footnote.
  [`docs/compatibility.md`](docs/compatibility.md) sets out what the mode does
  and does not cover, and which client is tested against it.

## Verifying the command line client

The client is the trust anchor, so it is worth being able to check rather than
assume. Each release publishes a binary for every supported platform and a
`SHA256SUMS` file beside them, at
[github.com/Serraniel/sendan/releases](https://github.com/Serraniel/sendan/releases).
[`docs/cli.md`](docs/cli.md) has the per-platform download and install steps.

**Check what you downloaded:**

```sh
sha256sum -c SHA256SUMS --ignore-missing
sendan version          # must match the release you took the checksums from
```

That tells you the file is the one the release published. It does not tell you
the release was built from the source in this repository — for that, build it
yourself and compare:

```sh
VERSION=<the release you are checking>      # e.g. v0.3.3

git checkout "$VERSION"

SENDAN_VERSION="$VERSION" \
SENDAN_COMMIT=<the commit the release names> \
  ./scripts/release-build.sh

sha256sum -c dist/SHA256SUMS
```

Identical bytes mean the published binary contains nothing that is not in the
source you just read.

> [!IMPORTANT]
> **Use the same Go toolchain.** Two versions of the compiler do not produce the
> same bytes, and a mismatch looks exactly like a compromised binary. Each
> release records the version it used; `REPRODUCING.md` beside the binaries has
> the exact command.

The build is deterministic because it is made so: `CGO_ENABLED=0` (also what
makes it static, with no runtime dependency), `-trimpath` so no path from the
building machine survives, `-buildvcs=false` so no version control state leaks
in, and `-buildid=` because that identifier is not stable across environments.
Version and commit are injected rather than discovered, which is why a
reproduction has to pass them.

Continuous integration builds every target **twice**, with the build cache
cleared in between, and fails the release if the checksums differ. That check
runs the same script you would.

> [!NOTE]
> **`SHA256SUMS` is signed**, with the same Sigstore signature as the manifest,
> so replacing the checksums beside a binary does not go unnoticed:
>
> ```sh
> cosign verify-blob \
>   --bundle SHA256SUMS.sigstore.json \
>   --certificate-identity-regexp '^https://github\.com/Serraniel/sendan/\.github/workflows/release\.yml@' \
>   --certificate-oidc-issuer https://token.actions.githubusercontent.com \
>   SHA256SUMS
> ```
>
> What that establishes is that the file came from this project's release
> workflow — not that the workflow was honest, since a compromise of this
> repository can produce it. **A reproduction from source is the stronger
> check**, because it does not depend on the release page, the signature, or the
> pipeline being honest.

## Verifying an instance

The client bundle is the trust boundary: the server only ever holds ciphertext,
so what decides whether a file is safe is the JavaScript the instance delivered.
Checking an instance therefore means checking what it served.

```sh
sendan verify https://files.example.org
```

```
  instance   https://files.example.org
  claims     v0.3.3, commit 1a2b3c4, unmodified
  manifest   v0.3.3
             signed by this build's release key

  ✓ 41 of 41 assets match the published client
```

and when they do not, the exit status is non-zero and the assets are named:

```
  ✗ /_app/immutable/chunks/crypto.BxK2.js
      served   sha256-9f3a…
      expected sha256-2c71…

  This instance is not serving the published client. Do not assume
  uploads made through it are end-to-end encrypted.
```

The manifest comes from the **release**, never from the instance — an instance
serving the statement it is measured against would be attesting to itself.
`--manifest <path|url>` takes one directly, which is how a fork with its own
releases is checked, and how this works offline.

`/api/source` is read only to know *which* published build to compare against.
It is a claim, and an instance that lies about its version is caught by the
digests failing to match the version it named.

### The manifest must be signed

A manifest fetched over the network is refused unless it carries a valid
detached signature by the release key, whose public half is compiled into the
binary rather than fetched — a key obtained at the moment of checking is a key
whoever answers the request gets to choose. **Refused, not warned about:**
carrying on after a bad signature would replace the question "is this the
published client?" with "does this instance agree with a file I found next to
it?", which anyone who can reach that file can answer however they like.

Two cases are reported differently, because they call for different things:

| | |
|---|---|
| the signature does not verify | the manifest is not the one that was published |
| no signature is published | that release cannot be checked at all |

`--key <line\|path>` checks against a key you obtained some other way, which is
how a fork's releases are verified.

A manifest given as a **local file** is used without a signature, and the report
says so. Somebody who built the client from source and produced their own
manifest is the authority for it; demanding our signature on their own work
would ask them to trust us about something they already know first-hand.

### Verifying the manifest by hand

Two signatures cover the manifest, and `sendan verify` requires both.

The first is [minisign](https://jedisct1.github.io/minisign/) format, so the
command line client is not the only thing that can check it:

```sh
VERSION=<the release you are checking>
gh release download "$VERSION" -p 'manifest.json*'
minisign -Vm manifest.json -P '<the release public key>'
```

The second is **SLH-DSA** — SPHINCS+ as standardised — which rests only on hash
functions and so is not exposed to Shor's algorithm:

```sh
go run ./tools/pq-sign verify release.pqpub manifest.json
```

Signing is the one place in this project where post-quantum primitives genuinely
apply. The encryption is symmetric and already out of reach; a signature is
different, because it has to still mean something years after it was made. An
adversary who records a release today and eventually has a quantum computer
defeats the first signature and not the second.

SLH-DSA has no third-party tool equivalent to minisign, so unlike the first this
signature can only be checked with software from this repository. That is the
cost of the conservative scheme, and it is why it is the *second* signature
rather than the only one.

Both public keys are published in [`docs/cli.md`](docs/cli.md). A signature also
goes into Sigstore's public transparency log at release time, which is a second,
independent record of what was published and by which workflow:

```sh
cosign verify-blob \
  --bundle manifest.json.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/Serraniel/sendan/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  manifest.json
```

### What these signatures do not establish

> [!IMPORTANT]
> **All three signing keys are reachable by the release pipeline, so a
> compromise of this repository can produce every one of them.** Releases are
> tagged and signed automatically, and anything automation can do unattended,
> whoever controls the automation can also do. No signature here survives that.

That is a deliberate trade, and what is bought with it is **discovery rather
than prevention**:

- Every Sigstore signature is recorded in a **public transparency log**, bound
  to the workflow run that made it. A malicious release cannot be produced
  quietly; it leaves a permanent public record naming what signed it and when.
- The build is **reproducible**. Anyone can rebuild from source and compare
  bytes, so a backdoor has to be present in source that anybody can read, not
  smuggled into a binary.

### What the Sigstore bundles are, and are not

A release publishes `manifest.json.sigstore.json` and
`SHA256SUMS.sigstore.json`, and the container image is signed through Sigstore
too. **The client does not verify any of them**, and that is a decision rather
than an omission: doing it properly costs 365 further modules and triples the
size of the one binary whose smallness is the argument for auditing it
(`internal/signature/minisign.go`).

So the trust boundary is:

- **Authenticity of a release rests on Ed25519 and SLH-DSA, both required.**
  Two families, one of which a quantum computer breaks and one of which it does
  not. Neither is sufficient alone.
- **The Sigstore material is supplementary.** Its value is the transparency log
  - the discovery property above - and the convenience of tooling that already
  speaks Sigstore.
- **A consumer who verifies only a bundle is trusting a different thing**: a
  Fulcio-issued **ECDSA** certificate binding the signature to a workflow run,
  plus the log. That is a reasonable thing for a distribution packager to do and
  it is not what this project's own check establishes. If the curve were broken,
  the bundles would be forgeable while the signature pair still stood.

That asymmetry is why the bundles are kept rather than removed: they carry a
property the pair does not have, they are not load-bearing for authenticity, and
a packager who wants them should know which of the two they are relying on.
`internal/client`'s tests hold the boundary in place - a bundle must neither
rescue a missing signature nor be fetched at all.

"We cannot stop it, and it cannot be done silently" is a weaker property than
an offline key would give, and it is the true one. An offline key would also
not survive a *persistent* compromise, since the public key the client checks
against lives in this source tree and could be replaced — it would protect
already-installed clients and make the change visible in history, which is the
part that is genuinely lost here.

The three signatures still fail differently, which is why there are three:

| | Cannot be forged by |
|---|---|
| Sigstore | anyone unable to run this workflow — and every issuance is logged |
| minisign | anyone without the release key, and it is checkable by a tool this project did not write |
| SLH-DSA | anyone with a quantum computer and a recording of this release |

The last is the one that outlives the others: an adversary who archives a
release today and factors elliptic curves in a decade defeats the first two and
not the third.

`SHA256SUMS` is signed the same way, so the checksum file the install
instructions tell you to trust is itself checkable.

### What this establishes

| | |
|---|---|
| The instance serves the published client | **verified**, for the response this verifier received |
| The client was modified | **detected** |
| `/api/source` misreports the version | **detected** |
| A backdoored bundle served to a chosen victim and a clean one to verifiers | ⚠️ **not detected** |
| Server-side code | not covered, and does not need to be: it only ever holds ciphertext |

That last gap is inherent to verifying from a different client than the victim
uses. It is narrowed by anyone being able to run this, from anywhere, at any
time: a broad attack is visible to any observer, so it has to be precisely
targeted to survive. Closing it for a specific person would need a verifier
inside their browser, which `docs/design.md` §7.1 records as considered and not
planned.

> [!NOTE]
> Verifying the binary (above) and verifying an instance (here) answer different
> questions, and both are worth asking. The first says the program doing the
> checking is the published one. The second says the instance is serving the
> published client. Neither implies the other.

## Cryptographic inventory

[`crypto-inventory.json`](crypto-inventory.json) lists every primitive this
project uses: the parameters, the component, the implementation behind it, and
whether the command line client - the trust anchor - links it. Each release
carries it rendered as a CycloneDX 1.6 cryptographic bill of materials,
`sendan.cbom.json`, checksummed in `SHA256SUMS` with the binaries.

It is written by hand, because which parameters matter and why is a decision
rather than something a scanner can read off the imports.
`scripts/check-crypto-inventory.sh` is what makes it trustworthy anyway: it
fails when a parameter the inventory states has moved in the code, when Go
imports a cryptographic package no entry declares, and when the browser client
names an algorithm nobody declared. The inventory cannot quietly stop being
true.

Two things it is worth reading the inventory for:

- **Nine of the eleven assets are in the trust anchor**, and one of those nine
  is the only primitive this project calls through a third-party
  implementation: SLH-DSA, from `cloudflare/circl`. Ed25519, AES, HKDF, SHA-256
  and the CSPRNG all come from the Go standard library.
- **This project calls no elliptic curve other than Edwards25519.**
  `crypto/ecdsa` is imported once, by the TLS proxy the browser tests need,
  which is never released. Sigstore's bundles do rest on ECDSA, and the client
  deliberately does not verify them - see [What these signatures do not
  establish](#what-these-signatures-do-not-establish).

What this project *calls* and what the binary *contains* are different
questions, and the second one has a longer answer.
[`trust-anchor-crypto.txt`](trust-anchor-crypto.txt) records it: 89 packages,
because `crypto/tls` reaches ECDSA, RSA, DSA, MD5, RC4, SHA-1 and DES, and
because `circl` brings its own SHA-3, Keccak and KangarooTwelve along with
SLH-DSA. Go's own `crypto/mlkem`, `crypto/mldsa` and `crypto/hpke` are in there
too, which is why the client negotiates a hybrid TLS key exchange without this
project configuring one.

`scripts/check-trust-anchor.sh` fails when that list changes, so a dependency
bump that adds a primitive to the trust anchor arrives as a diff somebody reads
rather than as a surprise in a binary.

## When a primitive falls

[`docs/incident-playbook.md`](docs/incident-playbook.md) is what to do when
something in the inventory is broken, weakened, or credibly reported to be:
how to tell an incident from a rumour, the order the steps have to happen in,
and the one that is a trap - a release signed with only the surviving signature
family fails for every client already installed.

It is written in advance because none of that is obvious while it is happening,
and it has not been rehearsed yet, which the document says at the top.

## Cryptographic design

The full scheme, including the reasoning for using AES-256-GCM and for **not**
adding a post-quantum layer, is documented in [`docs/design.md`](docs/design.md).

If you believe the design itself is wrong — as opposed to the implementation —
that is a very welcome report, and the design document is the right thing to
critique.
