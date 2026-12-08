# linchpin

[![CI][ci-badge]][ci] [![License: MIT][lic-badge]](LICENSE) [![Python][py-badge]](pyproject.toml)
[![Release][rel-badge]][rel]

[ci-badge]: https://github.com/chriswayneh/linchpin/actions/workflows/ci.yml/badge.svg?branch=main
[ci]: https://github.com/chriswayneh/linchpin/actions/workflows/ci.yml
[lic-badge]: https://img.shields.io/badge/license-MIT-blue.svg
[py-badge]: https://img.shields.io/badge/python-3.10%2B-blue.svg
[rel-badge]: https://img.shields.io/badge/release-v0.2.1-blue.svg
[rel]: https://github.com/chriswayneh/linchpin/releases/tag/v0.2.1

**A read-only CLI that finds identity drift across Entra ID, Okta, Atlassian Crowd and
Bitbucket, and explains every finding.**

## Demo

<p align="center">
<img src="docs/assets/demo.gif"
alt="linchpin v0.2.1 demo: signals and identity from seeded fixtures"
width="100%">
</p>

The GIF replays real v0.2.1 `--demo` output (seeded data only; no IdP or
app accounts). [Run the demo](docs/demo.md).

## Quick start

### Try it
```bash
pip install git+https://github.com/chriswayneh/linchpin.git@v0.2.1
linchpin identity --demo
linchpin signals --demo
```

Real output from v0.2.1.
Every row is shown; the REASON column and the per-finding evidence lines are omitted to fit
the page (use `--format json` to see the evidence):

```text
$ linchpin identity --demo
RULE_ID  SEVERITY  USER                          SOURCE
-------  --------  ----------------------------  ---------
ID004    critical  hugo.evans@example.com        okta
ID004    critical  isla.hughes@example.com       entra
ID001    high      contractor.old@example.com    bitbucket
ID001    high      svc.legacy-build@example.com  crowd
ID002    high      ben.adams@example.com         bitbucket
ID002    high      ben.adams@example.com         crowd
ID002    high      dev.adams@example.com         bitbucket
ID002    high      dev.adams@example.com         crowd
ID002    high      hugo.adams@example.com        bitbucket
ID002    high      hugo.adams@example.com        crowd
ID003    medium    dev.chen@example.com          crowd
ID003    medium    sam.nguyen@example.com        okta
ID005    medium    hugo.adams@example.com        okta
13 finding(s).

$ linchpin signals --demo
RULE_ID  SEVERITY  USER                      SOURCE
-------  --------  ------------------------  ---------
SIG002   critical  ben.adams@example.com     bitbucket
SIG001   high      chloe.garcia@example.com  bitbucket
2 finding(s).
```

`--demo` uses seeded fake users on `example.com` across all four sources, so no tenant or
export is needed. The same seed always gives the same output.

### Unreleased v0.3.0 (main)
This branch has the unreleased v0.3.0 work. Its output starts with a **Run details** block
(output schema 2); see [Output formats](#output-formats).

```bash
pip install git+https://github.com/chriswayneh/linchpin.git@main
linchpin identity --demo
linchpin signals --demo
```

Real output from unreleased v0.3.0 (main), trimmed the same way:

```text
$ linchpin identity --demo
Run details
  schema_version:  2
  tool_version:    0.2.1
  run_time:        2026-10-01T15:00:00Z
  incomplete:      no
  unknown_okta_statuses: 0
  mfa_unknown:     0
  never_signed_in: 0
  privilege_unknown: 0
  privilege_unknown_disabled: 0
  sources:
    entra      entra.json      10aeef93b5dce8e0bfa14cbbc819e46140a31d5363ebd61941d58fe717e6bdbd
    okta       okta.json       952eb3b36409a985046d0680b0fe9987a34b3a7a710e16f1a88ee7e1be08128e
    crowd      crowd.json      263be05d02937de73430326d46c7cd4d12d5ac70a4f3ecebfa2f498d9ee42e73
    bitbucket  bitbucket.json  98c9ccb042aad655e0e24bd3a1377b920d0524bcbecb376dce6767699fa68e32

RULE_ID  SEVERITY  USER                          SOURCE
-------  --------  ----------------------------  ---------
ID004    critical  hugo.evans@example.com        okta
ID004    critical  isla.hughes@example.com       entra
ID001    high      contractor.old@example.com    bitbucket
ID001    high      svc.legacy-build@example.com  crowd
ID002    high      ben.adams@example.com         bitbucket
ID002    high      ben.adams@example.com         crowd
ID002    high      dev.adams@example.com         bitbucket
ID002    high      dev.adams@example.com         crowd
ID003    medium    dev.chen@example.com          crowd
ID003    medium    sam.nguyen@example.com        okta
ID005    medium    hugo.adams@example.com        okta
11 finding(s).

$ linchpin signals --demo
Run details
  schema_version:  2
  tool_version:    0.2.1
  run_time:        2026-10-01T15:00:00Z
  incomplete:      no
  unknown_okta_statuses: 0
  mfa_unknown:     0
  never_signed_in: 0
  privilege_unknown: 0
  privilege_unknown_disabled: 0
  sources:
    entra      entra.json      10aeef93b5dce8e0bfa14cbbc819e46140a31d5363ebd61941d58fe717e6bdbd
    okta       okta.json       952eb3b36409a985046d0680b0fe9987a34b3a7a710e16f1a88ee7e1be08128e
    crowd      crowd.json      263be05d02937de73430326d46c7cd4d12d5ac70a4f3ecebfa2f498d9ee42e73
    bitbucket  bitbucket.json  98c9ccb042aad655e0e24bd3a1377b920d0524bcbecb376dce6767699fa68e32

RULE_ID  SEVERITY  USER                      SOURCE
-------  --------  ------------------------  ---------
SIG002   critical  ben.adams@example.com     bitbucket
SIG001   high      chloe.garcia@example.com  bitbucket
2 finding(s).
```

### Install
```bash
git clone https://github.com/chriswayneh/linchpin.git
cd linchpin
pip install .            # or: pip install -e '.[dev]' for development
linchpin --version
```

Requires Python 3.10 or newer.

```bash
linchpin identity --demo                 # identity hygiene, table output
linchpin signals --demo --format json    # insider-risk signals as JSON
linchpin identity --data ./exports --format csv > identity.csv
```

### Development
```bash
pip install -e '.[dev]'
ruff check . && ruff format --check .
pytest            # branch coverage, enforces --cov-fail-under=85
mypy && bandit -r src && pip-audit --skip-editable
```

## Features

### The problem
Each system has its own copy of your users, and they drift apart:

- **Leavers still active in apps:** disabled in Entra or Okta, still enabled in Crowd or
  Bitbucket, sometimes still cloning repos after their leave date.
- **Privileged users without MFA:** Entra privileged roles or Okta admins with no MFA enrolled.
- **Stale and orphaned accounts:** no login in months, or app accounts with no identity
  provider record at all.

linchpin correlates the four exports by email and flags these cases. Each finding has a rule
id, a severity, a reason and the exact evidence fields behind it.

**Who it's for:** IAM and security engineers, auditors who need explainable evidence, and
platform teams who own Atlassian and Bitbucket access.

linchpin never calls an identity provider or application. It reads exported JSON files (or
built-in `--demo` data) and prints findings. It has no runtime dependencies.

## Usage

### Commands
| Command | What it does |
|---|---|
| `identity` | Identity hygiene: rules ID001 to ID005 |
| `signals` | Insider-risk signals: rules SIG001 and SIG002 |

#### Flags for both commands

| Flag | Default | Meaning |
|---|---|---|
| `--demo` | | Use seeded fake demo data (one of `--demo` or `--data` is required) |
| `--data DIR` | | Directory with `entra.json`, `okta.json`, `crowd.json`, `bitbucket.json` |
| `--seed N` | `42` | Demo RNG seed; same seed gives the same data |
| `--users N` | `30` | Demo user count, 7 to 300 |
| `--now TS` | demo epoch or current UTC | Reference time (ISO-8601) for all windows |
| `--format` | `table` | `table`, `json`, `csv` or `markdown` |

The demo epoch is `2026-10-01T15:00:00Z`. With `--data`, `--now` defaults to the current UTC
time.

#### Command-specific flags

| Command | Flag | Default | Meaning |
|---|---|---|---|
| `identity` | `--stale-days N` | `90` | ID003 stale window, at least 1 |
| `signals` | `--mass-threshold N` | `10` | SIG001 distinct repos per off-hours day, at least 1 |
| `signals` | `--leaver-window-days N` | `30` | SIG002 look-back for leave dates, at least 0 |

#### Input files

With `--data DIR`, missing files are treated as empty, so results for that source are
incomplete. linchpin then prints one warning on stderr
(`linchpin: warning: incomplete run: missing export file(s): ...`) and marks the run
`incomplete` in every output format, listing the missing sources. The exit code stays 0.
"Missing" means the directory entry does not exist. An export that is present but cannot be
reached is a load error (exit 2) instead: a dangling symlink (`broken symlink (target does not
exist)`), a symlink loop, or permission denied (`cannot access (...)`).

Users are correlated by normalized (trimmed, lowercased) email: Entra `mail`, else
`userPrincipalName`; Okta `email`, else `login`.
Times are evaluated in UTC.

**Duplicate identities:** if several records in one export normalize to the same email, ID005
lists every duplicate record (its index and identifier fields) and `first_index`, the index of
the first one in file order (informational only; it does not select a record for matching).
ID002 checks every duplicate Entra/Okta record, so it fires if any of them is disabled,
whatever the file order; its evidence lists every disabled value, deduplicated and sorted (for
example `"okta.status": ["DEPROVISIONED", "SUSPENDED"]`). Findings are labeled with the
identifier the source correlates on (Entra `mail`/`userPrincipalName`, Okta `email`/`login`).

#### Entra exports from Microsoft Graph

`entra.json` can be the simple array linchpin always accepted, or the output of Microsoft
Graph saved to files. linchpin only reads files you already exported: it makes no network
calls and never follows `@odata.nextLink`. Save each response exactly as Graph returned it,
the whole `{"value": [...]}` envelope, not just the array. Put these files in `--data DIR`:

| File | Graph request it holds |
| --- | --- |
| `entra.json` | `GET /users?$select=id,userPrincipalName,mail,accountEnabled,signInActivity` |
| `entra-users-<name>.json` | more pages of the same request (`<name>`: letters, digits `._-`) |
| `entra-mfa.json` | `GET /reports/authenticationMethods/userRegistrationDetails` |
| `entra-mfa-<name>.json` | more pages of the report |

Pages are read in this order: `entra.json`, then `entra-users-*.json` in natural order (digit
runs compared by value, so `-2` comes before `-10`; same for the report). One page is enough
when there is no `@odata.nextLink`. The shape is detected from
the content: a row of the other shape, a simple-format field (`mfaRegistered`, `isPrivileged`,
`lastSignInDateTime`) in a Graph row, a Graph field (`signInActivity`, `isMfaRegistered`) in a
simple array, a simple array combined with other Entra files, an unexpected top-level key, a
non-string value, an invalid timestamp, a control character, more than 100 Entra files, or Entra
files over the 200 MB read limit together are load errors (exit 2). A file
name that starts `entra-users-` or `entra-mfa-` but is not of the form above is also an error.
Users and report rows are joined case-insensitively on `id`; only when the user or the row has
no `id` does `userPrincipalName` decide. Two different ids are never joined.

| Internal field | Taken from |
| --- | --- |
| `userPrincipalName`, `mail` | users: `userPrincipalName`, `mail` (match key: `mail`, else UPN) |
| `accountEnabled` | users: `accountEnabled` |
| `lastSignInDateTime` | users: `signInActivity`, see below; `null` means never signed in |
| `mfaRegistered` | report: `isMfaRegistered` (missing from the report: unknown) |
| `isPrivileged` | report: `isAdmin` (missing from the report: unknown) |

- **What sets privileged:** only the report's `isAdmin`, which Microsoft documents as "the user
  has an admin role in the tenant". There is no separate privileged flag in Graph. Any
  admin role counts, so ID004 may cover more accounts than you consider privileged.
- **Last sign-in:** if `lastSuccessfulSignInDateTime` is present it is used, because it is the
  last successful sign-in, interactive or not, and `lastSignInDateTime` and
  `lastNonInteractiveSignInDateTime` also record failed attempts, which do not show an account
  is in use. `null` there means no recorded successful sign-in. Microsoft added the field on
  1 December 2023 and did not backfill it, so a user whose last sign-in is older shows as never
  signed in. If the field is absent (older exports), the later of the other two is used.
  `signInActivity` needs Entra ID P1 or P2 and the `AuditLog.Read.All` permission.
- **MFA:** `isMfaRegistered` is used, not `isMfaCapable` (which also depends on policy). A user
  missing from the report has unknown MFA and unknown privilege, so ID004 cannot evaluate it:
  linchpin prints a stderr warning with the count. Microsoft documents that the report does
  not cover disabled users. If several report rows match one user, the conservative value is
  kept: any `false` MFA, any `true` admin.
- **Report rows with no user** are kept as Entra records with no sign-in data (so ID003 reports
  them as never signed in) and a warning is printed. Such a row still counts as an Entra
  identity, so it suppresses ID001 (orphaned app account) for that email. Without
  `entra-mfa.json`, or when no user has `signInActivity`, or when a page chain is not complete
  (see below), a warning says so. These warnings go to stderr for `identity` only and are not
  part of the run details.
- **Page chains:** each chain (the users export, the MFA registration report) is checked in two
  ways, and either problem marks the run `incomplete`, adds
  `entra users (paging incomplete: <why>)` and/or `entra mfa report (paging incomplete: <why>)`
  to `incomplete_reasons`, and makes `identity` print a stderr warning.
  - Order-independent: the chain must have exactly one page without an `@odata.nextLink`. If
    every page has an `@odata.nextLink`, later pages were not saved. If more than one page has
    none, pages of two chains or a duplicated last page are mixed.
  - Order-aware: walk the pages in read order (`entra.json` first, then the extra pages in
    natural order). If exactly one page has no `@odata.nextLink` but a later page in that order
    still has one, the reason is `page after terminal page has @odata.nextLink`.
  A missing middle page cannot be detected when the last page is present and follows it in
  read order, because the saved pages still have exactly one page without a next link.
- **Page file names:** extra pages are ordered naturally, so `entra-users-2.json` comes before
  `entra-users-10.json` and plain numbers need no zero padding. Zero-padded names
  (`entra-users-01.json`) also work.
- **Unknown privilege:** an Entra account whose `isPrivileged` is missing or null cannot be
  evaluated by ID004 (ID004 needs `isPrivileged: true`). This happens for every user when no
  MFA registration report is supplied, for a user missing from a supplied report, and for a
  report row whose `isAdmin` is null (also when duplicate rows merge null with `false`). There
  are no per-account findings for this. Instead the run details list the enabled accounts
  (`accountEnabled` true or null) in `privilege_unknown` (count and identifiers: the
  `userPrincipalName`, followed by ` (mail)` only when `mail` differs from it ignoring case),
  and the run is marked `incomplete`:
  `entra mfa report missing (ID004 not evaluated)` when no report was supplied but Graph-shaped
  users were, or `entra mfa report: N enabled user(s) missing (ID004 not evaluated)` when
  enabled users are missing from a supplied report or have unknown privilege there. Disabled
  accounts (`accountEnabled: false`) with unknown privilege are expected, because Microsoft's
  report does not cover disabled users; they are only counted in
  `privilege_unknown_disabled`. The simple `entra.json` array carries `isPrivileged` itself, so
  it is affected only where that field is missing or null; its reason is
  `entra isPrivileged missing or null: N enabled user(s) (ID004 not evaluated)`.
- **File names that differ only in case:** a file in `--data DIR` whose name matches an export
  file name (`entra.json`, `okta.json`, `crowd.json`, `bitbucket.json`, `entra-users-*.json`,
  `entra-mfa*.json`) except for letter case is not read. linchpin prints a stderr warning
  naming it, so it is not ignored silently.
- **Long values in errors:** when a load error repeats a value from an export (a key, a
  timestamp, a file name), the value is shown with `repr()` escaping and cut to 64 characters
  with `...`; if the value is a quoted string, the closing quote is kept after the `...`
  (`'abc...'`).
- **Guests:** a B2B guest `userPrincipalName` such as
  `henry_partner.example.com#EXT#@tenant.onmicrosoft.com` is kept as it is; the real address is
  in `mail`, which is what correlation uses.
- **Timestamps:** Graph may return seven fractional digits; they are cut to microseconds.

References (Microsoft Learn, `learn.microsoft.com/en-us/graph/`): `api/resources/user`,
`api/resources/signinactivity`, `api/resources/userregistrationdetails`,
`api/authenticationmethodsroot-list-userregistrationdetails` and `paging`.
The fictional example in `tests/fixtures/entra_graph/` shows every file.

#### Output formats

`table` (default), `json`, `csv`, and `markdown`: a report with summary counts by severity and
by rule, then a findings table. Every format starts with a **Run details** block:

- `schema_version`: the output schema version (`2` since v0.3.0; v0.1.x and v0.2.x output is
  schema 1, which was never printed).
- `tool_version`: the linchpin version that produced the output.
- `run_time`: the reference time the rules used, UTC ISO 8601 in whole seconds: `--now` if
  given, else the demo epoch `2026-10-01T15:00:00Z` with `--demo`, else the current UTC time
  with `--data`.
- `incomplete` and `missing_sources`: `incomplete` is `yes`/`true` when an expected export file
  (`entra.json`, `okta.json`, `crowd.json`, `bitbucket.json`) was missing from `--data DIR`.
  `missing_sources` lists the missing providers. It is also `yes`/`true` when
  `incomplete_reasons` is not empty. `--demo` is always complete.
- `incomplete_reasons`: other reasons the run is incomplete, besides missing export files:
  a page chain that is not complete (`entra users (paging incomplete: <why>)`,
  `entra mfa report (paging incomplete: <why>)`, see above), and unknown privilege
  (`entra mfa report missing (ID004 not evaluated)`,
  `entra mfa report: N enabled user(s) missing (ID004 not evaluated)`,
  `entra isPrivileged missing or null: N enabled user(s) (ID004 not evaluated)`). JSON lists
  them as an array, empty when there are none. CSV and Markdown join them with `; `, or show
  `(none)`. The table shows them inside its `incomplete` line, like `missing_sources`.
- `sources`: each source that was read, with its provider, file name (not a path) and SHA-256.
  With `--data`, the hash is of the exact file bytes. With `--demo`, no files are read, so the
  hash is of the generated source's canonical JSON (sorted keys, compact separators), labeled
  with the export file name that provider would use.
- `unknown_okta_statuses`: the Okta `status` values that are not one of Okta's eight documented
  statuses after normalizing (see [Okta statuses](#rules)). JSON shows an object with `count`
  and `values`: the sorted distinct raw values, each shown safely with `ascii()`. The table,
  CSV and Markdown run details show `0`, or `N: ` followed by those values. The list is capped
  everywhere, including the stderr warning: at most 20 values, each at most 64 characters
  (ending in `...` when cut), then `(+K more)` if values were left out. `count` (and `N`) is
  always the true distinct total. The cap does not apply to ID002 finding evidence.
- `mfa_unknown`: the number of privileged Entra (`isPrivileged: true`) and admin Okta
  (`isAdmin: true`) records whose MFA field (Entra `mfaRegistered`, Okta `mfaEnrolled`) is
  missing or null. ID004 fails closed and reports each of these as critical with the reason
  `Privileged account: MFA status unknown`.
- `never_signed_in`: the number of Entra, Okta and Crowd records that ID003 evaluates whose
  last sign-in is never signed in (see [Never signed in vs stale](#rules)).
- `privilege_unknown`: the enabled Entra accounts (`accountEnabled` true or null) whose
  `isPrivileged` is missing or null, so ID004 cannot evaluate them. JSON shows an object with
  `count` (records) and `values` (the sorted distinct identifiers: the `userPrincipalName`,
  followed by ` (mail)` only when `mail` differs from it ignoring case), capped and
  `ascii()`-escaped like `unknown_okta_statuses`: at most 20
  values of at most 64 characters, then `(+K more)`. The table, CSV and Markdown run details
  show `0`, or `N: ` followed by those values, through the same CSV and Markdown escaping.
- `privilege_unknown_disabled`: the number of disabled Entra accounts (`accountEnabled: false`)
  whose `isPrivileged` is missing or null. Info only; they are not listed and do not make the
  run incomplete.

Placement per format: table output prints a `Run details` block before the findings table;
Markdown has a `## Run details` section before `## Summary`; CSV starts with `#` comment lines
before the header row. Each comment line is one CSV cell, written through `csv.writer`. A
quoted cell would start with `"`, which `pandas.read_csv(comment='#')` (C engine) does not
skip, so in these comment lines `,` and `"` are escaped as `\u002c` and `\u0022` (CR and LF
as `\u000d` and `\u000a`). Each physical comment line therefore starts with `# `, and no comma
splits it into more cells, so a value such as `=HYPERLINK(...)` inside a status cannot become
its own formula cell. If the text after `# ` starts with `=`, `+`, `-` or `@`, it is prefixed
with `'`. To read the CSV findings, skip those lines: in pandas use
`pandas.read_csv(path, comment='#')`; in Python's `csv` module filter out rows whose first
field starts with `#`; in a spreadsheet, delete the rows that start with `#`. JSON is an object
(output schema 2) with `schema_version`, `tool_version`, `run_time`, `incomplete`,
`missing_sources`, `sources`, `unknown_okta_statuses`, `mfa_unknown`, `never_signed_in` and
`findings`, where `findings` is the list that v0.2.x printed as the whole document.

In Markdown output, control characters and Unicode line
separators are removed, `&`, `<` and `>` become HTML entities, Markdown syntax characters
(including `|`) are backslash-escaped, and `:`, `.`, `/` and `@` are written as character
references (with an invisible word joiner) so GitHub and linkify renderers create no autolinks,
links or images.

### Rules
| Rule | Severity | Meaning |
|---|---|---|
| ID001 | high | Active Crowd/Bitbucket account with no Entra or Okta identity (orphan) |
| ID002 | high | Disabled in Entra / disabled in Okta but active in Crowd/Bitbucket |
| ID003 | medium | Entra/Okta/Crowd (not disabled or pending): stale or never signed in |
| ID004 | critical | Entra privileged or Okta admin: MFA `false`, or missing or null (unknown) |
| ID005 | medium | Several records in one export share a normalized email (duplicate identity) |
| SIG001 | high | At least `--mass-threshold` distinct repos off-hours in one UTC day |
| SIG002 | critical | Bitbucket activity after a recent leave date, up to `--now` |

A null or missing Okta `status` or Entra `accountEnabled` is treated as unknown: it never fires
ID002 as disabled, and the account is still checked by ID003. A null or missing Crowd `active`
also keeps the account in ID003 (ID003 covers Entra, Okta and Crowd only).

**Okta statuses.** Okta's eight documented user statuses are grouped as follows. Before
matching, every non-null status is normalized: Unicode NFKC normalization (so fullwidth
letters become ASCII), surrounding whitespace stripped, and uppercased. So `suspended`,
` Suspended ` and the fullwidth form all match `SUSPENDED`, and `staged` or ` Staged `
match `STAGED`. NFKC does not turn lookalike letters from other scripts into Latin letters,
so a Cyrillic lookalike of `SUSPENDED` does not match it.

| Okta `status`, normalized | Group | ID002 (disabled in IdP, active in app) | ID003 (stale login) |
|---|---|---|---|
| `ACTIVE` | Live | Counts as enabled: does not fire | Checked |
| `PASSWORD_EXPIRED` | Live | Counts as enabled: does not fire | Checked |
| `LOCKED_OUT` | Live | Counts as enabled: does not fire | Checked |
| `RECOVERY` | Live | Counts as enabled: does not fire | Checked |
| `STAGED` | Not yet active | Pending activation: does not fire | Skipped |
| `PROVISIONED` | Not yet active | Pending activation: does not fire | Skipped |
| `SUSPENDED` | Disabled | Fires if the app account is active | Skipped |
| `DEPROVISIONED` | Disabled | Fires if the app account is active | Skipped |
| null or missing | Unknown | Does not fire | Checked |
| any other non-null value | Unrecognized | Fails closed: fires if app account is active | Checked |

- **Live:** the account can sign in, or gets access back by being unlocked (`LOCKED_OUT`),
  finishing a password reset (`RECOVERY`) or changing an expired password (`PASSWORD_EXPIRED`).
  These are live credentials, so ID002 does not treat them as disabled in Okta.
- **Not yet active:** `STAGED` (created, activation not started) and `PROVISIONED` (waiting for
  the user to finish activation). The account was never enabled and was not disabled by an
  admin, so ID002 does not fire. ID003 skips it because a pending account is not expected to
  have signed in.
- **Disabled:** `SUSPENDED` (an admin suspended it; the user can't sign in) and `DEPROVISIONED`
  (deactivated; app assignments removed and password deleted).
- **Unrecognized:** a non-null value that is still not one of the eight statuses after
  normalizing, for example `""`, `DELETED` or a Cyrillic lookalike of `SUSPENDED`. ID002 fails
  closed and treats it as possibly disabled, so it fires if the app account is active. The
  finding's reason says the Okta status was unrecognized and shows it safely with `ascii()`,
  and its evidence lists these raw values under `okta.status_unrecognized`. ID003 still checks
  the account. Every unrecognized raw value in the Okta export (correlated or not) is listed in
  the run details as `unknown_okta_statuses`, and linchpin prints one warning on stderr per run
  (`linchpin: warning: unrecognized Okta status value(s): ...`). With `identity`, the warning
  ends with `; ID002 treats them as possibly disabled`. With `signals`, which does not run
  ID002, that clause is left out.
- **Unknown (null or missing):** never fires ID002 and is not listed in `unknown_okta_statuses`.

**Never signed in vs stale (ID003).** ID003 keeps its rule id and medium severity for both
cases and labels them separately in the reason and in the evidence field `sign_in`:

- **Never signed in:** the last sign-in is missing, null, `""`, or the explicit `never`,
  `Never` or `NEVER`. Reason: `Never signed in: no recorded sign-in`. Evidence:
  `"sign_in": "never"`.
- **Stale:** the last sign-in is an ISO-8601 timestamp older than `--stale-days`. Reason:
  `Stale login: no authentication within the stale window`. Evidence: `"sign_in": "stale"`.

The evidence field `sign_in` is `"never"` or `"stale"` to match the label.

The evidence field for the timestamp (for example `okta.lastLogin`) holds the raw value, and
`days_since` is null for never signed in. The `--stale-days` threshold is unchanged (default
90). The same accounts are skipped as before: disabled accounts in any source, and Okta
`STAGED`/`PROVISIONED`. Before v0.3, a missing, null or empty last sign-in was reported as
"Stale login", and an explicit `never` was a load error. The loader now accepts `never`,
`Never` and `NEVER` only in the last sign-in fields (Entra `lastSignInDateTime`, Okta
`lastLogin`, Crowd `lastAuthenticated`); any other non-ISO string, and `never` in a leave
date or event timestamp, is still a load error (exit 2).

**MFA unknown (ID004).** ID004 reports privileged Entra (`isPrivileged: true`) and admin Okta
(`isAdmin: true`) accounts. It fails closed when the MFA field is missing or null, so dropping
the MFA field from an export cannot hide the finding:

| MFA field (Entra `mfaRegistered`, Okta `mfaEnrolled`) | ID004 | Reason | Evidence `mfa` |
|---|---|---|---|
| `false` | critical | `Privileged account without MFA` | `"false"` |
| missing or null | critical | `Privileged account: MFA status unknown` | `"unknown"` |
| `true` | does not fire | | |

The evidence also holds the raw privilege flag and MFA field, for example
`{"entra.isPrivileged": true, "entra.mfaRegistered": null, "mfa": "unknown"}`. ID004 does not
skip disabled privileged or admin accounts, for explicit `false` or for unknown MFA. A
non-privileged account with unknown MFA gives no finding. A missing or null privilege flag
(Entra `isPrivileged`, Okta `isAdmin`) still raises no finding. Enabled Entra accounts with a
missing or null `isPrivileged` are listed in `privilege_unknown`, and the run is marked
incomplete. The run details field `mfa_unknown`
counts the privileged or admin records with unknown MFA. No new rule id is added (ID006 is
planned for the dormant privileged rule). Before v0.3, a missing or null MFA field was falsy
and fired critical ID004 with the reason `Privileged account without MFA`.

Off-hours means a weekend, or outside 07:00-20:00 UTC. SIG002 fires only when the leave date is
within `[now - window, now]` and the activity is after the leave date and not after `now`.

Every finding has `rule_id`, `severity`, `user`, `source`, `reason` and `evidence`.
Identity findings for accounts without an email use the lowercased login, name or username,
else `(no email)`. Signals skip events and leavers with no email, so no SIG row has an empty
user.

### Exit codes
| Code | Meaning |
|---|---|
| 0 | Success, with or without findings, including incomplete runs (missing export files) |
| 1 | Not used on purpose: only an unexpected internal error (uncaught exception) |
| 2 | Usage error (bad arguments, out-of-range flags, bad or too early `--now`), or a load error |

Load errors include a missing data directory, a non-regular file, a file over 200 MB, unreadable
files, invalid UTF-8 or JSON, nesting too deep, malformed entries, non-string or control-character
identity fields, an Okta `status` that is not a string, non-boolean MFA/privilege/active flags,
and invalid timestamps. Email syntax is not validated.
Errors are one line on stderr, without a traceback.

### More
- [ROADMAP.md](ROADMAP.md): phases v0.1 to v1.0
- [SECURITY.md](SECURITY.md): how to report a vulnerability
- [CHANGELOG.md](CHANGELOG.md): release notes
- [SPEC.md](SPEC.md): scope and principles

## Architecture

```mermaid
flowchart LR
    entry["linchpin console script<br/>or python -m linchpin"] --> cli
    cli["cli.py<br/>argparse, --now and window checks,<br/>exit codes"]
    files[("Export files<br/>entra, okta, crowd,<br/>bitbucket .json")] --> loader
    cli -->|"--data DIR"| loader
    cli -->|"--demo"| demo
    loader["loader.py<br/>file, 200 MB cap,<br/>JSON, Entra Graph,<br/>type, control checks"]
    demo["demo.py<br/>seeded fake exports"]
    loader --> data(("exports dict"))
    demo --> data
    data --> rules["rules.py<br/>identity_findings / signal_findings"]
    rules --> findings(("sorted Findings"))
    findings --> output["output.py<br/>table / json / csv / markdown"]
    output --> stdout(["stdout"])
    models["models.py<br/>Finding, parse_ts, norm_email,<br/>control-char helpers"]
    models -.-> cli
    models -.-> loader
    models -.-> rules
    models -.-> output
```

| Module | Role | Imports (linchpin modules) |
|---|---|---|
| `cli.py` | Arguments, `--now` checks, runs commands, exit codes | the other modules |
| `loader.py` | Reads and validates `--data` exports | `entra`, `errors`, `models` |
| `entra.py` | Parses and joins Microsoft Graph Entra exports (files only) | `errors`, `models` |
| `errors.py` | `LoadError`, the exception for a bad or missing export | (none) |
| `demo.py` | Generates deterministic fake exports | (none) |
| `models.py` | `Finding`, timestamp and email normalization, control-character helpers | (none) |
| `rules.py` | The seven detection rules | `models` |
| `output.py` | Renders run details + findings (table/JSON/CSV/Markdown) | `models`, `runinfo` |
| `runinfo.py` | Run details: schema and tool versions, run time, source hashes | `loader` |

## Built with

**Languages** (GitHub language stats, checked 2026-10-21): Python 100%

**AI tools:**

- Grok Bot (confirmed by Chris, 2026-10-21)
- Cursor cloud agents (confirmed by Chris, 2026-10-21)

Commits made with AI help carry a `Co-authored-by` trailer from now on. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

See [ROADMAP.md](ROADMAP.md) for planned phases and [CHANGELOG.md](CHANGELOG.md) for released
versions.

## Security

See [SECURITY.md](SECURITY.md) for supported versions and how to report a vulnerability privately.

### Hardening
- **Control characters:** identity fields containing Unicode Cc, Cf, Cs, Zl or Zp characters
  (C0/C1 controls including CSI, bidi overrides and isolates, zero-width characters, unpaired
  surrogates, U+2028/U+2029 line separators) are rejected on load, and the error names the code
  point (e.g. `U+200D`), never the raw character. Table, CSV and Markdown output strip the same
  categories.
- **Bounded reads:** each export must be a regular file (`is_file()`), so directories and
  devices such as a symlink to `/dev/zero` are refused. At most 200 MB + 1 byte is read, so
  the cap does not trust `st_size`. The Entra Graph files share one 200 MB cap, at most 100
  files, and each is hashed into the run details.
- **CSV formula guard:** cells whose first non-whitespace character is `=`, `+`, `-` or `@` are
  prefixed with `'`.
- **Read-only:** no network calls and no writes; output goes to stdout only.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), including how to credit AI tools in commits.

## License

MIT. See [LICENSE](LICENSE).

## Acknowledgments

README layout adapted from
[Best-README-Template](https://github.com/othneildrew/Best-README-Template) by Othneil Drew.
