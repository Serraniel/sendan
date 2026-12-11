# The command line client

`sendan` sends and receives files through a Sendan instance, and checks that an
instance is serving the client it claims to.

It is a separate binary from the server on purpose. This is the program you are
asked to obtain and trust — see [`docs/design.md`](design.md) §7.1 — so it links
none of the server's dependencies: no database drivers, no object storage
client, no embedded web client.

## Building it

Needs [Go](https://go.dev/dl/) 1.26.11 or later, and nothing else. The patch
release is named because `go.mod` names it: a dependency raised the `go`
directive to 1.26.11, and an older toolchain declines the build rather than
guessing - `GOTOOLCHAIN` fetches a newer one for you unless you have set it to
`local`.

```sh
git clone https://github.com/Serraniel/sendan
cd sendan
go build -o sendan ./cmd/sendan-cli
./sendan version
```

That works on Linux, macOS and Windows alike. To produce the same static,
stripped binaries a release does — for all six platforms at once:

```sh
./scripts/release-build.sh
```

They land in `dist/`, with a `SHA256SUMS` and a `THIRD-PARTY-NOTICES.txt`
beside them.

## Installing a release

Each release carries a static binary per platform. There is nothing to install:
the binary has no runtime dependency.

Two generated files are published with them and both are covered by
`SHA256SUMS`:

| File | What it is |
|---|---|
| `THIRD-PARTY-NOTICES.txt` | the licence texts of the four Go modules this client links — the server's thirty-two are not in it, because they are not in this binary |
| `sendan.spdx.json` | the same four modules plus the Go toolchain, as an SPDX 2.3 bill of materials, for feeding into vulnerability tracking |

Both are generated from what the linker records rather than written by hand, and
one document covers all six platforms because all six link the same modules.
Licences in the SBOM read `NOASSERTION`: the notices file carries the texts, and
deciding that a given text *is* MIT rather than MIT-shaped is a judgement an
SBOM should not record as a fact.

| Platform | File |
|---|---|
| Linux, Intel/AMD | `sendan-linux-amd64` |
| Linux, ARM | `sendan-linux-arm64` |
| macOS, Intel | `sendan-darwin-amd64` |
| macOS, Apple silicon | `sendan-darwin-arm64` |
| Windows, Intel/AMD | `sendan-windows-amd64.exe` |
| Windows, ARM | `sendan-windows-arm64.exe` |

**Linux and macOS:**

```sh
curl -LO https://github.com/Serraniel/sendan/releases/latest/download/sendan-linux-amd64
curl -LO https://github.com/Serraniel/sendan/releases/latest/download/SHA256SUMS

sha256sum -c SHA256SUMS --ignore-missing        # shasum -a 256 -c on macOS
chmod +x sendan-linux-amd64
sudo mv sendan-linux-amd64 /usr/local/bin/sendan
sendan version
```

**Windows**, in PowerShell:

```powershell
curl.exe -LO https://github.com/Serraniel/sendan/releases/latest/download/sendan-windows-amd64.exe
curl.exe -LO https://github.com/Serraniel/sendan/releases/latest/download/SHA256SUMS

# Compare against the line for this file in SHA256SUMS
Get-FileHash .\sendan-windows-amd64.exe -Algorithm SHA256

.\sendan-windows-amd64.exe version
```

macOS will refuse an unsigned binary downloaded with a browser until it is
cleared: `xattr -d com.apple.quarantine sendan`. Downloading with `curl` avoids
the quarantine attribute entirely.

> [!IMPORTANT]
> **Checking the checksum is not optional if the operator is part of your threat
> model.** [`SECURITY.md`](../SECURITY.md) sets out what that check establishes,
> and how to go further by reproducing the build from source.

## Sending a file

```sh
sendan up --to https://files.example.org report.pdf
```

The link is printed on standard output and nothing else is, so it composes:

```sh
sendan up report.pdf | pbcopy
tar cz project | sendan up --name project.tgz
```

Set `SENDAN_INSTANCE` so `--to` need not be repeated:

```sh
export SENDAN_INSTANCE=https://files.example.org
sendan up report.pdf
```

### Options

| | |
|---|---|
| `--to <url>` | the instance, if `SENDAN_INSTANCE` is not set |
| `--name <name>` | the filename a recipient sees; **required** when reading a pipe, which carries none |
| `--password` | protect the file; prompts twice, and does not echo |
| `--password-file <path>` | read that password from a file |
| `--expires <duration>` | `30m`, `12h`, `7d`; the instance decides if omitted |
| `--downloads <n>` | allow `n` downloads, then remove it |

```sh
sendan up --password --expires 7d --downloads 3 report.pdf
```

> [!IMPORTANT]
> **There is no `--password <value>`.** An argument appears in the process list,
> in shell history, and in whatever a CI job records, and the password
> contributes to the key — so it is the one value that must not be written down.
> Use the prompt, a file, or `SENDAN_PASSWORD`.
>
> The prompt asks twice because a password mistyped here produces a file nobody
> can open: not you, who never tries it, and not the recipient, who is told only
> that the password did not work. Pressing return means no password at all.

After an upload you are also given an **owner token**. It is shown once and
stored nowhere; it is what removes the upload before it expires:

```sh
sendan delete 'https://files.example.org/d/…#…'
```

It asks for the token without echoing it, or reads it from `--token-file` or
`SENDAN_OWNER_TOKEN`. There is deliberately no `--token <value>`, for the same
reason there is no `--password <value>`: an argument appears in the process
list and in shell history, and this is the only thing that can remove the file.

The link identifies the upload; its secret is not sent. Removing a file does not
require the ability to read it.

The instance stores only a hash of the token, so it can check yours and cannot
produce one. If you lose it, the upload stays until it expires or runs out of
downloads — nobody can remove it early, including whoever runs the instance.

## Receiving a file

```sh
sendan down 'https://files.example.org/d/…#…'
```

Quote the link. Bourne-style shells pass an unquoted `#` through unharmed when
it is inside a word, but zsh with `extendedglob` treats it as a pattern
character, and a link is a URL that may contain other characters a shell reads.
Quoting costs nothing, and the failure it avoids is silent: the part after `#`
is the key, and a link that arrives truncated cannot be repaired by anybody.

| | |
|---|---|
| `-o <path>` | write here instead of the name the sender chose |
| `--accept-retired-scheme` | open a file stored in a wire format version this client has stopped accepting |
| `-o -` | write to standard output |

```sh
sendan down "$link" -o - | tar tz
```

A protected file prompts for the password, or takes `SENDAN_PASSWORD`. The file
is written under a temporary name and renamed only once it has passed its
integrity check, so an interrupted download never leaves something that looks
like the file.

### A retired format

Every upload records the wire format version that produced it, and a client
either implements that version or refuses — there is no negotiation, no
detection and no trying one to see (spec §11). Two refusals are possible, and
both are told apart from a wrong password, which is reported identically to a
damaged file on purpose:

- **Stored in a newer version than this client implements.** Update the client.
- **Stored in a version this client no longer accepts**, because something it
  relied on was retired. `--accept-retired-scheme` opens it anyway, for the case
  that matters: recovering your own data. Re-upload it afterwards, so the copy
  that remains is in the current format.

Refusing by default is the point. A client that quietly opened a retired format
would leave nobody with a reason to stop using it.

## Checking an instance

```sh
sendan verify https://files.example.org
```

Fetches every asset the published manifest names, from the instance, and
compares digests. Exit status is non-zero if anything differs.

| | |
|---|---|
| `--manifest <path\|url>` | compare against this manifest instead of the release for the version the instance claims |
| `--key <line\|path>` | require the manifest to be signed by this key instead of the one this build was published with |

`--manifest` is how a fork with its own releases is checked, and how this works
offline. [`SECURITY.md`](../SECURITY.md) sets out what a pass does and does not
establish.

### The release key

A manifest fetched over the network is refused unless it is signed by **both**
release keys — one Ed25519, one SLH-DSA. Their public halves are compiled into
the binary, so the copy you obtained carries the keys it checks against rather
than fetching them at the time of checking.

Two schemes because they fail differently. Ed25519 is checkable with `minisign`,
which means this program is not the only thing that can verify a release.
SLH-DSA rests only on hash functions, so a signature made today still means
something to somebody who eventually has a quantum computer — and it can only be
checked with software from this repository. Requiring both means a forgery has to
defeat the one still standing.

Both are made by the release pipeline, so **neither survives a compromise of the
project's repository**. What that leaves is set out in
[`SECURITY.md`](../SECURITY.md): a public transparency log and a reproducible
build, which make a bad release discoverable rather than impossible. Verifying
against a manifest you built yourself, below, does not depend on any of it.

The keys these releases are signed with, compiled into the client and repeated
here so that a copy obtained elsewhere can be compared against them:

```
Ed25519  RWQt826yhqM+nKsvcrv1lu/eePUVXmE2haeCmGUBpgzwu7CWVZxyRUVk
SLH-DSA  U/vAc3e81vHgYeqfxDWYGHjGAtTZm4bz5Tz4lM42TJs=
```

> [!TIP]
> **`--manifest` against a manifest you built yourself is the stronger check**,
> because it compares the instance to a client you produced rather than to a
> statement somebody else signed:
>
> ```sh
> (cd web && npm ci && npm run build)
> ./scripts/asset-manifest.sh /tmp/manifest.json
> sendan verify https://files.example.org --manifest /tmp/manifest.json
> ```

The first signature is in [minisign](https://jedisct1.github.io/minisign/)
format, so `minisign -Vm manifest.json -P RWQt826yhqM+nKsvcrv1lu/eePUVXmE2haeCmGUBpgzwu7CWVZxyRUVk`
checks it without this program.
The second is checked with `tools/pq-sign verify`.
[`SECURITY.md`](../SECURITY.md) gives the full procedure for both.

## Environment

| Variable | Meaning |
|---|---|
| `SENDAN_INSTANCE` | where `sendan up` uploads. A link carries its own origin, so `down` and `verify` ignore this. |
| `SENDAN_PASSWORD` | the password, for uploading and for opening a protected file. |

## Exit status

| | |
|---|---|
| `0` | it worked |
| `1` | it did not, and standard error says why |
| `130` | interrupted |

`sendan verify` uses `1` for an instance that is not serving the published
client, which is a real answer rather than a failure to check — the output says
which it was.
