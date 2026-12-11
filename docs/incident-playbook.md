<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# When a primitive falls

What to do when a cryptographic primitive this project depends on is broken,
weakened, or credibly reported to be. Written in advance, because the steps have
an order that is not obvious under pressure, and one of them is a trap.

The inventory of what is at stake is [`crypto-inventory.json`](../crypto-inventory.json)
for what this project calls, and [`trust-anchor-crypto.txt`](../trust-anchor-crypto.txt)
for what the client contains.

Last rehearsed: **never**. See [Rehearsal](#rehearsal).

## 1. Decide whether this is an incident

Most cryptographic news is not. December 2026 produced three different kinds of
report in one fortnight, and only one of them would have justified acting:

| Kind | Example | Action |
|---|---|---|
| A rumour, relayed in good faith | "P-256 is broken", disputed by a former NSA cybersecurity director | Watch. Record nothing in the design documents |
| An official statement naming no algorithm | ONCD, NSA and CISA, 2 December 2026 | Watch, and date the entry in `docs/design.md` §2.4.1 |
| A published result with parameters | Anthropic's lattice papers, 30 November 2026 | Assess against the inventory: does anything here rest on that assumption? |
| A deprecation with a date | NIST disallowing the classical curves after 2035 | Plan. This is not an incident, it is a schedule |
| A demonstrated attack, or a CVE with a fixed version | — | **Act, from §2 or §3** |

The maintainer decides. "We are watching this" is a legitimate outcome and
should be written down with its date, so the next reader can tell a considered
non-decision from an oversight.

## 2. If a signature family falls

Ed25519 or SLH-DSA. The property that buys time:
[`sendan verify` requires both](../SECURITY.md#verifying-the-command-line-client),
so one family falling makes nothing immediately forgeable. Do not rush.

**The trap: you cannot simply stop using the broken primitive.** Every installed
client *requires* both signatures. A release signed with only the surviving one
fails verification for everybody, which looks exactly like an attack and trains
people to use `--insecure` flags. The order therefore has to be:

1. **Add, do not remove.** Generate a key in a third family and sign releases
   with all three. Installed clients keep checking the two they know and keep
   passing. Candidates for the third: ML-DSA if the break was in a hash-based
   scheme, a code-based or hash-based scheme if it was in a lattice one —
   independent families, per `docs/design.md` §2.4.1.
2. **Release a client that requires the surviving family and the new one**, and
   that refuses the broken one. That release is signed with all three, so the
   clients people already have can verify it. This is the step that has to exist
   before the next one.
3. **Announce the cutoff** (§4), with a date, and leave time measured in
   releases rather than days.
4. **After the cutoff, stop signing with the broken primitive.** Clients older
   than step 2 now fail. That is intended, and the failure message must say so
   rather than reading like tampering. The recovery path is a client obtained
   through a different trust route: a distribution package, or a reproducible
   build from source.

Two things to settle while doing it:

- **The new key.** All signing keys are reachable by the release pipeline
  (`SECURITY.md`), so a new one is generated the same way and its public half
  ships in `cmd/sendan-cli/verify.go`. There is no offline-key story to
  pretend to here.
- **Historical releases.** Do not re-sign old assets: rewriting published
  artefacts destroys the ability to compare what people already downloaded.
  Publish instead a single **digest list of every past release, signed in the
  new family**, so an old artefact can still be authenticated without being
  altered.

## 3. If a data-path primitive falls

AES-256-GCM, Argon2id, HKDF-SHA-256, or SHA-256 in the key schedule.

Be honest about what cannot be fixed: **files already stored cannot be
re-encrypted.** The server holds no key material capable of reading them — that
is the point of the design — so there is no migration, only replacement. An
adversary who already has a copy of a ciphertext is beyond reach of anything
done after the fact.

What can be done, in this order:

1. **Stop accepting new uploads in the broken version, immediately.** A
   server-side switch, not a client release: it takes effect for everybody at
   once and costs nothing to reverse if the report turns out to be wrong.
2. **Define the new scheme version** — new labels, per `docs/spec/`'s §11 — and
   ship clients that write it. The scheme version in the stored record is what
   makes this possible without negotiation; see
   [#396](https://github.com/Serraniel/sendan/issues/396).
3. **Retire the old version in clients**, which refuse it with a distinct error
   and the documented escape hatch for people recovering their own data.
4. **Tell holders of live links** (§4) that the link is no longer private, that
   re-uploading is the only remedy, and how to delete what is still stored.
   Expiry means much of it will age out without anybody acting.
5. **Consider shredding server-side.** The per-file server-side key exists for
   exactly this kind of lever: destroying it makes the stored blob unreadable to
   anyone who does not already hold a copy. It protects the people who have not
   been attacked yet, and nobody else. Whether to do it to other people's data
   without asking is the operator's call, not this project's, and the
   documentation should say so rather than decide for them.

## 4. Telling people

A release note is not a notification, and a self-hoster is not watching this
repository.

- **Publish a GitHub Security Advisory.** It is the one channel that reaches
  dependency tooling and people who never read release notes.
- **Say it in the release**, in the first line of the notes, not under a
  heading.
- **Say what an operator must do**, as a list of commands where possible. An
  advisory that explains a cryptographic result without telling an operator
  which switch to flip will be read and not acted on.
- **Say what a recipient must do**, separately, in language that does not assume
  they know what a KDF is. They have a link, and they need to know whether the
  file behind it is still private.
- **Do not wait for a fix to announce a decision.** "We are not going to
  re-encrypt your files, and here is why" is information people need on day one.

## Rehearsal

**An untested playbook is a document, not a capability.**

Once, and then once a year or whenever this file changes: pick a primitive,
pretend it fell this morning, and walk the steps on a branch. Not a thought
experiment — produce the artefacts. Generate the third signing key, sign a
manifest three ways, check that an unmodified client still verifies it, write
the advisory text, and flip the server-side switch in a test instance.

Then record the date at the top of this file and what the rehearsal changed. The
first rehearsal will change something; that is what it is for.
