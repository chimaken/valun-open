# Valun GitHub Action

Add a pull-request bond gate, audit PR diffs, verify portable Valun evidence offline, check claim status, or advance contributor bounty payouts with `fitzss/valun-open@v0.9.32`.

The examples use **`valun-testnet-1` at https://valun.tech**. Credits and test reserves have **no real-money value**. One Credit is 1,000,000 nanoERG, or 0.001 tERG.

## One-command quickstart

Run this from your repository, replacing `OWNER/REPO` and `YOUR-HANDLE`:

```sh
uvx --from valun==0.9.32 valun gh init --repo OWNER/REPO --payee YOUR-HANDLE
```

This generates:

- `.github/workflows/valun-pr-gate.yml`: a fork-safe PR gate with a sticky comment.
- `.valun/README.md`: contributor instructions for claims and optional bonds.

Review and commit both files. With an explicit `--payee`, generation needs no joined Valun profile or Valun secret. The payee is the maintainer’s lowercase Valun handle or participant ID.

The generated gate is advisory: it sets `fail-on-unbonded: 'false'`. The enforcing example below sets it to `'true'`.

Use `--min-bond 3` to request at least three Credits, `--dry-run` to preview, or `--dir DIR` to choose the destination. Existing target files are refused unless you supply `--force`; paths resolving outside the destination through symlinks are refused. If you omit `--payee`, the command needs a connected profile from which to obtain it.

## Security architecture and fork-PR threat model

A fork author controls PR text, branch contents and proposed workflow changes. Treat all of them as untrusted data.

| Mode | Trust boundary |
|---|---|
| `gate-pr` | Runs under `pull_request_target` with **ZERO `actions/checkout` steps and ZERO Valun secrets**. Reads PR metadata and evidence through APIs. |
| `verify-bundles` | May check out PR files as data. Verification blocks network sockets and name lookups, and refuses symlinks and paths resolving outside `$GITHUB_WORKSPACE`. Needs no Valun profile. |
| `payout-watch` | Loads a signing profile only in a separate, event-gated workflow using trusted configuration from the base repository’s default branch. Executes no contributor branch code. |

The composite action sets up Python 3.12 through `actions/setup-python@v5` and runs `scripts/gh_action_runner.py`. It uses the action’s bundled `python/src` through `PYTHONPATH` when available, with a pinned package installation as fallback.

**Inputs cross into the runner through `INPUT_*` environment variables.** GitHub context is read through `GITHUB_*` environment variables and the event payload. Never interpolate `${{ github.event.* }}` or action inputs into a `run:` shell string. Expressions in `with:`, `env:` and job conditions remain data or workflow configuration.

For the PR gate, keep the job free of checkouts, PR scripts, PR-provided local actions and dependency installation from the contributor’s branch. Its GitHub token authorizes API reads and the optional PR comment; it carries no Valun signing credential.

For bundle verification, the `socket.socket` guard applies during verification. Downloading actions, setting up Python or installing the pinned package can still require network access.

For payouts, the runner rejects `pull_request`, `pull_request_review` and `pull_request_review_comment` events with `unsafe_event_for_secret_mode`, exit code 2, **before reading `VALUN_PROFILE_JSON`**. Keep the workflow allowlist as well: this rejection list does not authorize secret use under `pull_request_target`.

Output writes use unique random heredoc delimiters matching `ghadelim_<32hex>` and reject NUL bytes. Step summaries never print tokens, private keys or raw secret environment values.

## Mode 1: `gate-pr`

The Cold PR gate exempts authors whose GitHub association is `OWNER`, `MEMBER` or `COLLABORATOR`. Other authors need an accepted bond deal or Standing Counter presentment.

Save as `.github/workflows/valun-pr-gate.yml`:

```yaml
name: Valun PR Gate

# Fork-PR safe: ZERO actions/checkout steps and ZERO Valun secrets.
# PR text is read as data inside Python, never interpolated into shell commands.
on:
  pull_request_target:
    types: [opened, edited, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

jobs:
  valun-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Verify Valun PR bond or Standing Counter presentment
        id: gate
        uses: fitzss/valun-open@v0.9.32
        with:
          mode: gate-pr
          payee: 'YOUR-HANDLE'
          min-bond: '3'
          post-comment: 'true'
          fail-on-unbonded: 'true'
```

This example enforces a three-Credit minimum. Omit `min-bond` for the action’s default threshold of zero, or set `fail-on-unbonded: 'false'` for an advisory rollout.

An outside contributor adds **one** marker to the PR description, outside Markdown fences and HTML comments. For a bond deal:

```text
Valun-Bond: vd_0123456789abcdef
```

Or, for a Standing Counter presentment of the maintainer’s notes:

```text
Valun-Presentment: vpr_0123456789abcdef
```

Replace the example ID with the actual deal or presentment ID. Two different valid markers are ambiguous. Name the pull request (`OWNER/REPO#N` or its URL) in the bond deal's or presentment's description: when the maintainer's own profile checks the marker (`valun gh gate-pr`), a deal or presentment that does not name this pull request is refused, so one bond never covers two pull requests.

The gate evaluates the evidence against the configured payee and minimum amount. It reads promises and presentments; it does not collect or refund a bond. Neither a marker nor the gate’s parsed claim output establishes that the GitHub author controls the named Valun participant.

Passing verdicts are `exempt` and `bonded`. Other verdicts are `needs_bond`, `bad_marker`, `bond_unverified`, `bond_refused` and `bad_pr`. With `fail-on-unbonded: 'true'`, a nonpassing verdict exits 1.

With `post-comment: 'true'`, the action maintains one comment beginning with:

```html
<!-- valun-pr-gate -->
```

It updates an existing matching comment authored by `github-actions[bot]` or the authenticated account, skips an unchanged body, and creates one when none exists. A comment API HTTP 403 records `comment_status: skipped_readonly_token` without crashing gate evaluation. The bond verdict still determines enforcement.

## Mode 2: `verify-bundles`

Verify committed evidence without joining Valun, loading a profile or contacting a server during verification.

Supported files are JSON objects with one of these exact protocols:

| Protocol | Evidence checked |
|---|---|
| `valun-bill-bundle/1` | Signed bounty bill, plus included award, counter and note-receipt evidence and their required links. |
| `valun-counter-bundle/1` | Signed Standing Counter, plus included budget-card and dishonor-certificate evidence and their consistency. |
| `valun-note-receipt/1` | Note-receipt signatures and the evidence disclosed in the receipt. |

Put these files under `evidence/valun/`, then save as `.github/workflows/valun-verify-bundles.yml`:

```yaml
name: Verify Valun Evidence

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  verify-bundles:
    runs-on: ubuntu-latest
    steps:
      - name: Check out evidence as data
        uses: actions/checkout@v4
        with:
          persist-credentials: false

      - name: Verify portable Valun files offline
        id: verify
        uses: fitzss/valun-open@v0.9.32
        with:
          mode: verify-bundles
          bundle-glob: 'evidence/valun/**/*.json'
          expected-network: 'valun-testnet-1'
```

This checkout belongs in the ordinary `pull_request` verification job. Keep the `pull_request_target` gate checkout-free.

The example narrows the default glob so unrelated JSON files are excluded. Commit at least one supported evidence file, and inspect `verified-count` to see how many files verified. Unknown protocols are rejected rather than treated as verified evidence.

Verification blocks all network sockets and name lookups. Files are found without following links: a symlink the glob could select (a file, or a folder it would search) is refused, as is any path resolving outside `$GITHUB_WORKSPACE`. A file over 5 MiB, or one nested too deeply to parse, is reported as not verified. Evidence files are parsed and checked; repository scripts are not executed.

A passing result establishes what the included signatures and evidence support. It does not establish current unspent holdings, live reserve balances, complete dishonor history or external settlement. Missing evidence remains unavailable.

## Mode 3: `payout-watch`

The watcher reads a maintainer-approved list of bounties, finds a verified `Valun-Claim:` from each configured GitHub author, offers a payout deal, and advances payment after the contributor accepts and delivers.

An `issue_comment` event wakes the watcher; it does not authorize arbitrary payouts. Recipients and funding come from the trusted watch configuration.

The action reads the profile secret only for `schedule`, `workflow_dispatch`, or `issue_comment` on an issue (not a pull request) of a branch ref. Every other event, including `pull_request`, `pull_request_target` and `workflow_run`, is refused with `unsafe_event_for_secret_mode` before the secret is read.

### Prepare configuration, credentials and persistent state

Commit `.valun/payout-watch.json` on the default branch:

```json
{
  "entries": [
    {
      "repo": "OWNER/REPO",
      "issue": 123,
      "github_author": "CONTRIBUTOR-LOGIN",
      "escrow_deal": "vd_0123456789abcdef",
      "credits": "3"
    }
  ]
}
```

Replace every placeholder. `github_author` is the contributor’s GitHub login without `@`. `escrow_deal` identifies an already paid, verified deal through which the maintainer profile holds the funding note. It must pay the profile supplied to this workflow.

The configuration accepts a list or an object containing only `entries`, with 1–50 entries. Each entry requires `repo`, integer `issue`, `github_author` and `escrow_deal`. Optional fields are `issuer`, `credits`, `issuer_home` and `issuer_profile`; unknown fields are refused. Use each escrow deal once.

Omitting `credits` uses the escrow’s face value. Decimal Credits use strings such as `"2.5"`. The optional issuer-profile fields refer to separately provisioned, co-hosted issuer credentials; omit them for this example.

Create an Actions secret named **`VALUN_PROFILE_JSON`** containing the maintainer’s joined `default.json` profile, as JSON text or base64-encoded JSON. The profile contains signing credentials. Locate it using `valun status`; keep it out of commits, comments and logs. Keep the owner token separate. The profile’s existing approvals and limits continue to apply; see [Getting started](GETTING-STARTED.md#approvals-and-your-owner-token).

**Repeated watches require persistent payout state.** The payout engine records offers, paid entries, account bindings and posted transitions in `VALUN_HOME/gh-payouts.json`. A fresh book does not offer or pay twice: before any offer, the watcher looks for the payout deal it already offered for that escrow and claimant among its own deals and adopts it. It does lose the recorded GitHub account binding and comment history, so the next transition comment may repeat. Concurrency prevents overlapping runs; it does not replace that book.

The example therefore uses a dedicated self-hosted Linux runner labelled `valun-payout` and a persistent, private, writable `/var/lib/valun/payout-watch` directory. Keep this runner separate from contributor-code CI. Before enabling recurring payouts, verify that the action runner honors this `VALUN_HOME` and retains the same payout book across invocations. Then set the repository Actions variable **`VALUN_PAYOUT_PERSISTENCE_READY`** to `true`. Leave it unset until persistence is verified. The profile secret alone does not preserve the book.

### Workflow

Save as `.github/workflows/valun-payout-watch.yml`:

```yaml
name: Valun Payout Watch

on:
  issue_comment:
    types: [created]
  schedule:
    - cron: '17 * * * *'

permissions:
  contents: read
  issues: write

concurrency:
  group: valun-payout-watch
  cancel-in-progress: false

jobs:
  payout-watch:
    if: >-
      vars.VALUN_PAYOUT_PERSISTENCE_READY == 'true' &&
      (github.event_name == 'issue_comment' ||
       github.event_name == 'schedule')
    runs-on: [self-hosted, linux, valun-payout]
    env:
      VALUN_HOME: /var/lib/valun/payout-watch
    steps:
      - name: Read trusted configuration from the default branch
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.repository.default_branch }}
          persist-credentials: false
          sparse-checkout: |
            .valun/payout-watch.json
          sparse-checkout-cone-mode: false

      - name: Advance configured contributor payouts
        id: payout
        uses: fitzss/valun-open@v0.9.32
        with:
          mode: payout-watch
          watch-config: '.valun/payout-watch.json'
          valun-profile-json: ${{ secrets.VALUN_PROFILE_JSON }}
          post-comment: 'true'
```

Both the workflow and configuration must be present on the default branch. The checkout reads only trusted configuration; it never selects a contributor’s PR branch.

Only the configured GitHub author’s own claim counts. Edited claim comments are rejected because GitHub does not identify who edited them through this API. The contributor should post a fresh comment. Once an offer is recorded, changes to the numeric GitHub account ID or resolved Valun recipient stop advancement as `claim_changed`.

The normal progression is:

```text
waiting_for_claim → offered → waiting_for_delivery → payment_pending → paid
```

Some payments complete without a separate pending observation. Owner approvals, issuer consent or server processing can keep a payment pending.

With `post-comment: 'true'`, the watcher posts transition comments for `offered`, `paid`, `claim_unreadable`, `claim_changed` and `offer_ended`, remembering the last successfully commented status in the payout book.

## Mode 4: `audit-pr`

Audit a pull request's diff and its cold gate in one fork-safe step: the deterministic patch audit (diff hunk integrity, secrets in added lines, sensitive paths) combined with `evaluate_pr_gate`, as `valun gh audit-pr` reports it. Like `gate-pr`, it needs no code checkout and no Valun secret, so it runs under `pull_request_target`.

Save as `.github/workflows/valun-audit-pr.yml`:

```yaml
name: Valun PR Audit

on:
  pull_request_target:
    types: [opened, edited, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

jobs:
  valun-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Audit pull request diff and gate
        id: audit
        uses: fitzss/valun-open@v0.9.32
        with:
          mode: audit-pr
          post-comment: 'true'
```

The verdict is `clean` when the patch audit is clean and the gate passes, else `flagged`. A flagged result exits 1. No bond is checked: this mode holds no Valun secret, so a pull request that is not from a trusted author is flagged by its gate verdict (`needs_bond` or `bond_unverified`) even when its diff is clean; the summary says so.

With `post-comment: 'true'`, the action maintains one comment beginning with:

```html
<!-- valun-pr-audit -->
```

It updates an existing matching comment authored by `github-actions[bot]` or the authenticated account, skips an unchanged body, and creates one when none exists. A comment API HTTP 403 records `comment_status: skipped_readonly_token` without crashing the audit. The findings name a pattern, never the secret itself.

### SARIF output

Set `sarif-file` to write deterministic SARIF 2.1.0 alongside the verdict. Upload it to `github/codeql-action/upload-sarif@v3` for GitHub Code Scanning integration:

```yaml
      - name: Audit pull request diff and gate
        id: audit
        uses: fitzss/valun-open@v0.9.32
        with:
          mode: audit-pr
          post-comment: 'true'
          sarif-file: 'valun-audit.sarif'

      - name: Upload SARIF
        if: always() && steps.audit.outputs.sarif-path != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.audit.outputs.sarif-path }}
```

The path is relative to `$GITHUB_WORKSPACE`, without `..`, absolute paths or symlinks. The output `sarif-path` holds the written path (empty when `sarif-file` was not set).

## Mode 5: `claim-status`

Read-only claim status inspection: where a contributor's bounty claim stands on an issue or pull request. Needs no Valun secret and no code checkout. Calls `inspect_claim_status` and emits the stage in `verdict` (and the dedicated `stage` output), the full report in `summary-json`, and convenience outputs `bill-id`, `deal-id` and `next-command`.

```yaml
name: Valun Claim Status

on:
  workflow_dispatch:
    inputs:
      issue:
        description: 'Issue number'
        required: true

permissions:
  contents: read

jobs:
  claim-status:
    runs-on: ubuntu-latest
    steps:
      - name: Check claim status
        id: claim
        uses: fitzss/valun-open@v0.9.32
        with:
          mode: claim-status
          issue-number: ${{ github.event.inputs.issue }}
```

The `issue-number` input has an alias `issue`. When both are empty, the number is inferred from the GitHub event's issue or pull request number. The `repo` input defaults to `GITHUB_REPOSITORY` when empty. The optional `github-author` input filters which GitHub user's claim comments are read.

The stage names match `valun gh claim-status`: `bill_open_unclaimed`, `claimed_awaiting_offer`, `payout_offered`, `paid_ready_to_present`, `redeemed_at_counter`, `no_bill_or_claim` and others. The full report is in `summary-json`.

## Mode 6: `unified-gate` with a `VOUCHED.td` list

The unified `valun-gate/1` PR gate (anti-slop, maintainers, `/valun vouch` comments, endorsements, passports, bonds, micro-tasks) with zero Valun secrets and zero code checkout. Generate the workflow from your repository; `--repo` is read from your `origin` remote, and `.github/VOUCHED.td` (or `VOUCHED.td`) is enabled when it exists:

```sh
npx --yes @fitzdoud/valun@0.9.16 gate init --maintainer YOUR-HANDLE --write
```

The command prints the README badge Markdown after writing. `--standalone` writes the older inline-script workflow instead, and `--vouch-file PATH` names another list. Run it anywhere in your checkout: it reads `.git/config` itself (it never runs git), finds the checkout's root, and writes the workflow there. It refuses (exit 2) to write a gate for a placeholder repository: when no GitHub `origin` remote is found (an SSH host alias such as `git@github-work:OWNER/REPO` or a `url.<base>.insteadOf` shorthand is not resolved), pass `--repo OWNER/REPO`. Repository discovery follows git's own safety rules: it never climbs above your home folder or into a `GIT_CEILING_DIRECTORIES` entry, never adopts a `.git` at the file-system root or (on POSIX) one another user owns, and never follows a `gitdir:` or `commondir` to a network (UNC) path or outside a worktree or submodule layout.

The gate step runs only in your repository; in a fork, the job does nothing. In any other repository the first step fails, so a workflow copied or generated for the wrong repository shows a red check instead of a skipped job, which GitHub reports as Success:

```yaml
jobs:
  valun-gate:
    if: github.event_name == 'pull_request_target' || (github.event.issue.pull_request && (contains(github.event.comment.body, '/valun vouch') || contains(github.event.comment.body, '/gitbills vouch')))
    runs-on: ubuntu-24.04
    steps:
      - name: Refuse a gate generated for another repository
        if: github.repository != 'owner/repo' && github.event.repository.fork != true
        run: |
          echo "::error::valun-gate.yml was generated for owner/repo; re-run 'valun gate init' in this repository."
          exit 1
      - name: Valun unified PR gate
        if: github.repository == 'owner/repo'
        uses: fitzss/valun-open@v0.9.32
        with:
          mode: 'unified-gate'
          payee: 'your-handle'
          policy-mode: 'advisory'
          post-comment: 'true'
          vouch-file: '.github/VOUCHED.td'
```

`vouch-file` is a [mitchellh/vouch](https://github.com/mitchellh/vouch) list: one GitHub handle per line, an optional `platform:` prefix (`github` when absent; other platforms are skipped), `-handle` to denounce, details after a space, `#` comments. The runner reads it through the GitHub Contents API from the repository's **default branch** only, never from the pull request's head, so an author cannot vouch for themselves in their own pull request. The path must be relative (at most 120 characters of `A-Z a-z 0-9 _ . / -`, no `..` segment); any other value exits 2 before anything is read.

The runner, both clients and the server read a list with one algorithm (`valun-vouch-td/1`; the shared vectors are `spec/vectors/wave74-vouch-td-parity.json`):

- Slop is rejected first (`reject_slop`), whatever the list says.
- A denounced author is `reject_denounced_author` and fails the step in either policy mode, the repository owner included. A denouncement overrides a vouch for the same handle anywhere in the file.
- Hidden or malformed text can only take trust away. A line ends at any line break (CR-only files, U+2028 and NEL included). A line with control, bidi or invisible characters never vouches, but `- login`, `-@login`, `-login<TAB>reason`, a Unicode dash or a look-alike letter all still denounce.
- A vouched author whose clean diff nothing else passed is `pass_vouched_td`. A bot account is never passed by a vouch, and neither is a pull request that edits the configured `vouch-file` itself: it gets the scope reason `touches_vouch_list`, and only a maintainer's `/valun vouch` comment passes it on the list's behalf.
- The list is never judged in part, so it fails closed. A file over 262,144 bytes or 10,000 lines fails the step (exit 2, `vouch_file_too_large`) instead of having its tail ignored, since a denouncement may sit past any cut. A file that is not UTF-8 text fails it too (exit 2, `vouch_file_bad_encoding`): a UTF-16 byte-order mark, a NUL byte or invalid UTF-8.
- A `vouch-file` missing from the default branch (a typo, or a token without `contents: read`) is a `::warning::` and no list in `advisory` mode, and fails the step (exit 2, `vouch_file_not_found`) in `enforce` mode. Lines that vouch for no one (ignored, or with hidden characters) are a `::warning::` with their counts.

The list is also sent to the server as `vouched_td`, so a server that reads it (valun 0.9.17 or later) decides with it and reports the same `gate_sha256` that `evaluate_unified_pr_gate` / `evaluateUnifiedPrGate` re-derive offline. Against an older server, which ignores the field, the runner re-decides with the list where it changes the server's decision (`evaluation_mode` `remote+vouch_td`). A denouncement the runner reads is enforced even when the server read the list otherwise; a vouch it reads never overrides a server that read the list, and a server's rejection (`reject_*`, slop) is never turned into a pass. A server that refuses the list (HTTP 4xx) is never asked again without it: the offline gate decides with the list (`offline_fallback`), with a `::warning::`.

The `vouch-td-status` output is `vouched`, `denounced`, `unlisted`, or empty (no `vouch-file`, or no such file on the default branch). `summary-json` names the file, the branch read, its blob SHA, the list's `list_sha256` and its line counts (`ignored_lines`, `other_platform_lines`, `unsafe_lines`), and, after a server answered, `server_read` (and the server's `server_status` and `server_list_sha256` when it read the list).

### Read-only mode, the Job Summary scorecard and `gate doctor`

Many maintainers will not run `pull_request_target` or grant `pull-requests: write`. `--read-only` writes a gate with no write permission at all:

```sh
npx --yes @fitzdoud/valun gate init --read-only --write
```

The workflow runs `on: pull_request` with `permissions: contents: read, pull-requests: read` and `post-comment: 'false'`, and it pins `fitzss/valun-open` by the full commit SHA of a release tag (`uses: fitzss/valun-open@<40-hex> # vX.Y.Z`), so the local Diff X-Ray grades the file itself `A`. A tag pin such as `@vX.Y.Z` is graded `B` (`unpinned_github_action`), since a tag can be moved. `--read-only` pins the newest release this CLI knows by commit; `--action-sha SHA` pins another one, and adds the same SHA pin to the default workflow too. `pull_request` runs the workflow file as the pull request's merge commit has it, so a pull request can change its own check: review every change to `.github/workflows/`, for example with a CODEOWNERS entry. A `/valun vouch` comment cannot be recorded without a comment, so in read-only mode a maintainer vouches by adding the author to `VOUCHED.td` on the default branch.

On every run, with or without a comment, `unified-gate` writes the **GitBills PR Gate Scorecard** to the run's Job Summary (`$GITHUB_STEP_SUMMARY`): the decision, Layer 1 anti-slop, the local 14-rule Diff X-Ray (grade `A` to `F`, each signal with its fix; also the `security-grade` output), Layer 2 standing and `VOUCHED.td`, and, for a clean pull request from a newcomer, a copy-paste `/valun vouch <head_sha>` line. Every pull-request title, login and path in it is an inline code span, so it renders no HTML, link, image or @mention. It is written only to a regular file (a symbolic link is refused with a warning, never followed) and is at most 64 KiB. `post-comment: 'false'`, or a token that may not comment (HTTP 403, as on a fork's `pull_request` run), is a `::notice::` pointing at the Job Summary, never a failed step.

`/valun vouch <head_sha>` vouches for that commit only: when the pull request's head has moved since (a push after the comment), the run is `vouch_stale_commit` and nothing is passed. A bare `/valun vouch` still binds to the head at run time.

`/gitbills vouch` is the same command, and the runner reads a comment as the GitBills App does: the first line that is only `/gitbills vouch` or `/valun vouch` (any letter case, at most 3 leading spaces) decides, and a command inside a fenced code block, an HTML comment or an indented (code) line is no command, so quoting or explaining it vouches for nothing. Its argument is the full 40-hex head commit, an `@handle` (the head at run time, as no argument), or nothing; a shortened SHA is `vouch_short_sha`, and a login without its `@` makes the line no command. `/gitbills unvouch` and `/gitbills vouch revoke` are `ignored_unvouch` (a vouch ends with the next push), and a comment from a bot account or one a GitHub App posted is `vouch_unauthorized`. A workflow written by an older `gate init` starts only on `/valun vouch`: run `gate init --write` again to take both.

`valun gate doctor` checks a checkout's gate offline (`--json` for the `valun-gate-doctor/1` report; `--cwd DIR`; `--server URL` adds one bounded probe of `/pilot/v1/info`):

```sh
npx --yes @fitzdoud/valun gate doctor
```

It reads `owner/repo` from `.git/config` without running git, checks each `fitzss/valun-open` step in `.github/workflows/*.yml` (a full 40-hex commit pin passes; a tag or branch pin is a warning that names the exact commit to pin when it knows the release; `write-all` or a write scope beyond `pull-requests` fails; a `pull_request_target` job that checks out the pull request's head fails), parses `VOUCHED.td` as the Action does (a list the Action would refuse fails), and counts the individual `@login` owners in `CODEOWNERS`. It exits 0 when the gate is healthy, only needs attention, or is not set up yet (with the exact `valun gate init` to run), 1 when a check fails, and 2 for a bad option.

## Inputs reference

Quote boolean and numeric input values as strings in workflow YAML.

| Input | Default | Applies to | Meaning |
|---|---|---|---|
| `mode` | `'gate-pr'` | All | Exactly `gate-pr`, `unified-gate`, `audit-pr`, `verify-bundles`, `payout-watch`, `claim-status` or `record-outcome`. |
| `payee` | Unset | `gate-pr` | Required maintainer Valun handle or `vp_...` participant ID. |
| `min-bond` | `'0'` | `gate-pr` | Minimum bond in whole Credits. Positive values are converted to Credits × 1,000,000 nanoERG; zero adds no positive minimum. |
| `post-comment` | `'false'` | `gate-pr`, `audit-pr`, `unified-gate`, `payout-watch` | `'true'` enables the sticky gate comment, the sticky audit comment, or payout transition comments. With `'false'` (or a read-only token), `unified-gate`'s scorecard is in the Job Summary only. |
| `fail-on-unbonded` | `'true'` | `gate-pr` | Exits 1 unless the verdict is `exempt` or `bonded`. Set `'false'` for advisory evaluation. |
| `bundle-glob` | `'evidence/**/*.json'` | `verify-bundles` | Glob relative to `$GITHUB_WORKSPACE`. Paths and symlinks resolving outside the workspace are refused. |
| `expected-network` | `'valun-testnet-1'` | `verify-bundles` | Network the verified evidence must name. |
| `watch-config` | Unset | `payout-watch` | Required path to the watch configuration, relative to `$GITHUB_WORKSPACE`. |
| `valun-profile-json` | Unset | `payout-watch` | Required secret containing the maintainer’s `default.json` profile as JSON or base64-encoded JSON. Never echo it. |
| `server` | `'https://valun.tech'` | Online modes | Valun server URL. HTTPS is required; local tests may use `http://127.0.0.1:PORT`. |
| `github-token` | `${{ github.token }}` | GitHub API operations | Token for API reads and optional comments. Its permissions come from the calling workflow. |
| `sarif-file` | Unset | `audit-pr` | Relative path inside `$GITHUB_WORKSPACE` for SARIF 2.1.0 output. Refuses `..`, absolute paths and symlinks. |
| `issue-number` | Unset | `claim-status` | Issue or pull request number. Has alias `issue`; inferred from the event when both are empty. |
| `issue` | Unset | `claim-status` | Alias for `issue-number`. |
| `claimant` | Unset | `claim-status` | Optional Valun handle or participant ID. |
| `repo` | Unset | `claim-status` | GitHub repository (`owner/repo`); defaults to `GITHUB_REPOSITORY`. |
| `github-author` | Unset | `claim-status` | GitHub login to filter comments by. Validated strictly: letters, digits and hyphens, 1–39 characters. |
| `vouch-file` | Unset | `unified-gate` | A mitchellh/vouch `VOUCHED.td` path, read from the default branch only (never the PR head). Relative, no `..`, at most 120 characters of `A-Z a-z 0-9 _ . / -`. A list over 262,144 bytes or 10,000 lines, or not UTF-8 text, exits 2; a missing one exits 2 in `enforce` mode. |
| `valun-version` | Numeric version in `valun==0.9.32` | Package-install fallback | Package version installed if the action’s bundled Python source is unavailable. Leave the default when using the pinned action. |

## Outputs reference

GitHub Actions exposes outputs as strings. Mode-specific fields are meaningful when that mode produces them.

| Output | Meaning |
|---|---|
| `ok` | Result as `'true'` or `'false'`. An advisory gate’s successful process exit does not turn a failing verdict into passing evidence. |
| `mode` | Selected action mode. |
| `verdict` | Mode-specific verdict, including the PR gate verdict in `gate-pr` and `clean` or `flagged` in `audit-pr`. |
| `bond-id` | Bond deal or presentment identifier reported by the PR gate, when present. |
| `claim` | Claim marker value when available. Parsed claim text alone does not authorize a payout. |
| `verified-count` | Number of files successfully verified by `verify-bundles`. |
| `sarif-path` | Workspace-relative path of the written SARIF file (empty when `sarif-file` was not set). |
| `summary-json` | Structured JSON report for the selected mode, including its detailed results. |
| `stage` | `claim-status`: the claim lifecycle stage (sanitized single line). |
| `bill-id` | `claim-status`: the verified bill identifier, when present. |
| `deal-id` | `claim-status`: the payout or award deal identifier, when present. |
| `next-command` | `claim-status`: the suggested next command, when present (sanitized single line). |
| `vouch-td-status` | `unified-gate`: the PR author in `vouch-file`: `vouched`, `denounced`, `unlisted`, or empty. |
| `security-grade` | `unified-gate`: the local Diff X-Ray's risk grade, `A` to `F` (empty when it could not run). Advisory: it never changes the decision. |

For a step with `id: verify`, the count is available as `${{ steps.verify.outputs['verified-count'] }}`. Pass outputs through `env:` before consuming them in scripts; keep them out of shell command interpolation.

## Contributor claims and payout acceptance

Join once using your own handle and existing owner-approval policy:

```sh
uvx --from valun==0.9.32 valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME"
```

Post a fresh comment on the configured bounty issue or PR containing this line, with your actual handle, outside Markdown fences:

```text
Valun-Claim: YOUR-HANDLE
```

Check progress:

```sh
uvx --from valun==0.9.32 valun gh claim-status --repo OWNER/REPO --issue 123
```

`claim-status` is read-only. It reports the available bill, claim, payout and counter evidence, a stage and a suggested next command. Use `--json` for structured output, `--claimant HANDLE` to select a Valun claimant, or `--github-author LOGIN` to select the GitHub author when inspecting issue claims.

| Stage | Next step |
|---|---|
| `bill_open_unclaimed` | Post your claim. |
| `claim_unreadable` | Post a fresh, correctly formatted claim comment. |
| `claimed_awaiting_offer` | Wait for the maintainer’s watcher. |
| `payout_offered` | Review and accept the reported payout deal. |
| `payout_accepted_awaiting_transfer` | Wait for the watcher and any required approvals or consent. |
| `paid_ready_to_present` | Follow the suggested command to inspect or use the issuer’s counter. |
| `redeemed_at_counter` | Inspect the reported counter-redemption evidence. |
| `no_bill_or_claim` | Check the repository, issue number and selected claimant. |

When offered a payout, replace `DEAL_ID` with the reported ID:

```sh
uvx --from valun==0.9.32 valun gh accept-payout DEAL_ID
```

Use the joined profile named by your claim. For a named profile, place `--profile NAME` immediately after `valun`.

`accept-payout` verifies the offered deal, accepts it and delivers the required `claimed` acknowledgement. It can be repeated for the same deal. Follow any owner-approval instructions, then check `claim-status` again. Acceptance does not itself make the maintainer’s payment; a subsequent watcher cycle advances it.

## Evidence Honesty

On **`valun-testnet-1`**, Credits, tERG and test reserves carry **no real-money value**.

Report the event actually observed: a signed bill, an offered or accepted payout, an issued note, a transfer, a counter presentment, a signed set-off, a tracker commitment or an on-chain redemption. Keep pending states pending.

A verified signature establishes what a key signed. It does not prove live collateral, current spendable holdings, external monetary settlement or the quality of contributed work. Tracker netting is **committed, not final**; a set-off settles nothing externally. Read the [Trust model](https://valun.tech/trust) for the operator assumptions.

Team, operator-controlled and synthetic runs remain team tests. They do not establish voluntary external stranger trade; `first-light` stays `0` for team runs.