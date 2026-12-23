<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# The release bot app

Two jobs in this repository cannot finish their own work, for the same reason,
and a GitHub App is the fix for both. The workflows already take one; what is
missing is the app itself, which only somebody with admin on the repository can
create.

Until it exists, both jobs behave exactly as they do today. Nothing is broken by
waiting, and nothing needs editing when it arrives — two repository settings and
it is live.

## What it fixes

| Issue | Symptom | Cause |
|---|---|---|
| [#366](https://github.com/Serraniel/sendan/issues/366) | the release pull request sits `BLOCKED` with **zero** checks and nothing failing, and re-arms each time release-please updates it | a pull request opened by `github-actions[bot]` has its runs held as `action_required` under the repository's `first_time_contributors` policy |
| [#365](https://github.com/Serraniel/sendan/issues/365) | a tended dependency branch's new commit has no checks, so a pull request whose required checks never ran cannot merge | a push made with `GITHUB_TOKEN` starts **no** workflow run — GitHub's loop prevention, and deliberate |

Both are the same problem from different ends: the identity doing the work is one
GitHub refuses to let start a workflow. An app installation is a different
identity, and is subject to neither rule.

## Creating it

1. **Create a GitHub App** owned by this account (Settings → Developer settings
   → GitHub Apps → New GitHub App). Name it for what it does, for example
   `sendan-release-bot`. Homepage URL can be the repository. **Uncheck Webhook →
   Active**: nothing listens.

2. **Repository permissions** — only these two:

   | Permission | Level | Why |
   |---|---|---|
   | Contents | Read and write | push the release commit and tag; push regenerated notices to a dependency branch |
   | Pull requests | Read and write | open, update and label the release pull request |

   **Not Workflows.** The release pull request touches `CHANGELOG.md` and the
   version files, and since [#394](https://github.com/Serraniel/sendan/pull/394)
   the Go pin lives in `go.mod` and the `Dockerfile` alone, so no job here edits
   a workflow file. If something ever needs that permission, that is a change to
   argue for on its own, not one to grant in advance. See
   [#392](https://github.com/Serraniel/sendan/issues/392) for how that went last
   time.

3. **Install it on this repository only** (Install App → Only select
   repositories).

4. **Generate a private key** and keep the downloaded `.pem`. It is a
   credential: treat it like the signing keys, not like a config file.

5. **Tell the repository about it:**

   - Settings → Secrets and variables → Actions → **Variables** → New:
     `RELEASE_BOT_APP_ID`, the app's numeric ID.
   - Settings → Secrets and variables → Actions → **Secrets** → New:
     `RELEASE_BOT_PRIVATE_KEY`, the whole `.pem` including the
     `-----BEGIN...-----` lines.

The variable is what the workflows test to decide whether to use the app, so
setting the secret without the variable leaves them on the old path. That is why
the app id is a variable rather than a secret: a workflow cannot ask whether a
secret exists without leaking whether it exists, and the app id is not secret.

## Why an app rather than a personal access token

`release-please.md` records the decision to avoid a personal access token, and
that decision stands. An app satisfies it:

- **It is not a person.** A token belonging to an account carries that account's
  access to everything it can reach; an installation token reaches this
  repository and the two permissions above.
- **The minted token is short-lived.** `actions/create-github-app-token` mints
  one per run, valid for an hour. The long-lived secret is the private key,
  which is not a credential that can be replayed against the API on its own.
- **It is revocable without collateral.** Uninstalling the app or rotating its
  key affects these two jobs and nothing else.

## Verifying it works

After setting both values, trigger `Tend the dependency branches` manually and
watch for a check run appearing on the tended branch **without anybody touching
it**. For the release path, wait for the next release pull request and confirm it
has checks rather than zero — `gh pr checks` on it should list the required
checks instead of reporting none.

If the release pull request still shows no checks, the app is installed but the
variable is unset or misspelled: the workflow skipped the step and fell back to
the ambient token, which is the behaviour this document exists to replace.
