# linchpin — Spec

## Purpose
Correlate user identity exports across **Entra ID, Okta, Atlassian Crowd, and Bitbucket**
and flag identity-hygiene and insider-risk signals for IAM / security teams.

## Principles
- **CLI only.** No GUI, no server, no daemon.
- **Read-only.** Consumes exported files (or built-in `--demo` data). Never writes to,
  or calls, any identity provider or application.
- **Explainable.** Every finding carries `rule_id`, `severity`, `reason`, and `evidence`
  (the exact source fields and values that triggered it).
- **Deterministic.** Same input (or same `--seed`) → same output.
- **No secrets.** Exports should contain identity metadata only; no credentials are read or stored.

## Commands
- `linchpin identity` — identity hygiene: orphaned accounts, disabled-in-IdP-but-active-in-app,
  stale logins, privileged without MFA.
- `linchpin signals` — insider-risk signals: off-hours mass repo access, recent-leaver activity.

## Inputs
`--demo` (seeded fake data) or `--data DIR` containing `entra.json`, `okta.json`,
`crowd.json`, `bitbucket.json`. Users are correlated by normalized email. A missing export
file is treated as empty and makes the run incomplete (a stderr warning and `incomplete` in
the output); it is not an error. Only an absent directory entry counts as missing. An export
that is present but unreachable is a load error (exit 2): a dangling symlink, a symlink loop,
or permission denied.

`entra.json` is either the simple array or Microsoft Graph output saved to files (no network
calls, `@odata.nextLink` is never followed): `GET /users` pages in `entra.json` and
`entra-users-<name>.json`, and the `reports/authenticationMethods/userRegistrationDetails`
report in `entra-mfa.json` and `entra-mfa-<name>.json`. Each file is the Graph
`{"value": [...]}` envelope. Shape detection is strict and mixed or invalid shapes are load
errors (exit 2). Users join report rows on `id`, else `userPrincipalName`, case-insensitively.
Mapping: `mfaRegistered` from `isMfaRegistered`, `isPrivileged` from `isAdmin` (the report's
"has an admin role in the tenant"; nothing else sets it), `lastSignInDateTime` from
`signInActivity.lastSuccessfulSignInDateTime` when present, else the later of
`lastSignInDateTime` and `lastNonInteractiveSignInDateTime`; a null value is never signed in. A
user missing from the report has unknown MFA and unknown privilege, so ID004 gives no finding
for it; it is listed in `privilege_unknown` when enabled, and the CLI warns on stderr. Every file is read with the same safety checks
and listed in `sources` with its SHA-256. Each page chain (users export, report) is checked two ways. Order-independent: it must have
exactly one page without an `@odata.nextLink`; if every page has one, or more than one page has
none, the run is incomplete. Order-aware: in read order (`entra.json` first, then the extra
pages in natural order, digit runs by value), if exactly one page has no `@odata.nextLink` but
a later page still has one, the run is incomplete with the reason
`page after terminal page has @odata.nextLink`. In each case `incomplete` is true and
`incomplete_reasons` lists `entra users (paging incomplete: <why>)` and/or
`entra mfa report (paging incomplete: <why>)`, next to the stderr warning. A missing middle
page is not detectable when the last page is present and follows it in read order. Unknown privilege: enabled Entra accounts (`accountEnabled` true or null)
whose `isPrivileged` is missing or null are listed in the run-details field `privilege_unknown`
(`count` and `values`, capped and escaped like `unknown_okta_statuses`), and make the run
incomplete with `entra mfa report missing (ID004 not evaluated)` (no report supplied but
Graph-shaped users were) or `entra mfa report: N enabled user(s) missing (ID004 not evaluated)`.
Disabled accounts with unknown privilege are only counted in `privilege_unknown_disabled`. The
simple array is affected only where its own `isPrivileged` is missing or null. There are no
per-account findings for unknown privilege. A report-only row still counts as an Entra identity
and suppresses ID001 for that email. Files in `--data DIR` whose names differ from an export
file name only in letter case are not read and are named in a stderr warning. `lastSuccessfulSignInDateTime` was added on 1 December 2023 and not backfilled,
so a user whose last sign-in is older is reported as never signed in; this still fires ID003 at
the same severity. See the README for the full rules.

## Outputs
`--format table` (default), `json`, `csv`, `markdown` (summary counts plus a findings table,
escaped so exported values cannot inject HTML, links or table breaks).

Every format begins with run details: `schema_version` (2 since v0.3.0), `tool_version`,
`run_time` (the reference time the rules used: `--now`, else the demo epoch, else the current
UTC time), `incomplete` with `missing_sources`, and `sources` (provider, file name, SHA-256 of
each source read; for `--demo`, of the generated source's canonical JSON), and
`unknown_okta_statuses` (see Okta statuses), `mfa_unknown` (privileged Entra and admin Okta
records whose MFA field is missing or null) and `never_signed_in` (Entra, Okta and Crowd
records evaluated by ID003 with no recorded last sign-in). JSON output schema 2
is an object with these fields and a `findings` list; schema 1 (v0.1.x, v0.2.x) was the bare
findings list. CSV puts the run details on `#` comment lines before the header, each written
as one CSV cell through `csv.writer`. In these comment lines `,` and `"` are escaped as
`\u002c` and `\u0022` (CR and LF as `\u000d` and `\u000a`), so the line is not quoted and
still starts with `# `; otherwise `pandas.read_csv(comment='#')` (C engine) would not skip a
line that starts with `"`. If the text after `# ` starts with `=`, `+`, `-` or `@`, it is
prefixed with `'`. To read the CSV findings, skip those lines, e.g.
`pandas.read_csv(path, comment='#')`, or delete the `#` rows in a spreadsheet.

## Okta statuses
Okta's eight documented user statuses are grouped for ID002 and ID003. Every non-null status
is normalized before matching: Unicode NFKC normalization (fullwidth letters become ASCII),
surrounding whitespace stripped, and uppercased. So `suspended`, ` Suspended ` and the
fullwidth form match `SUSPENDED`. NFKC does not map lookalike letters from other scripts to
Latin letters, so a Cyrillic lookalike of `SUSPENDED` does not match it.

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

Live statuses are live credentials (the user can sign in, or gets access back by unlocking or
resetting the password), so ID002 treats them as enabled. Not-yet-active statuses are pending
activation: neither enabled nor disabled, so ID002 does not fire and ID003 skips them. A null
or missing status is unknown: ID002 does not fire and ID003 still checks the account.

An unrecognized status (non-null, still not one of the eight after normalizing, such as `""`,
`DELETED` or a Cyrillic lookalike) fails closed for ID002: it is treated as possibly disabled,
so ID002 fires if the app account is active. The finding's reason says the Okta status was
unrecognized and shows it safely with `ascii()`; its evidence lists these raw values under
`okta.status_unrecognized`, while `okta.status` lists known disabled statuses in normalized
form. ID003 still checks the account. The sorted distinct raw unrecognized values from every
Okta record are reported in the run details as `unknown_okta_statuses` (JSON: an object with
`count` and `values` shown with `ascii()`; other formats: `0` or `N: ` plus the values), and
one stderr warning per run lists them. With `identity`, the warning ends with
`; ID002 treats them as possibly disabled`; with `signals`, which does not run ID002, that
clause is left out. Output schema stays 2 (unreleased); the field is
additive, so consumers that validate strictly must allow it. null or missing statuses are not
listed there. The list is capped in the run details (all formats) and in the stderr warning:
at most 20 distinct values, each at most 64 characters (ending in `...` when cut, never inside
a backslash escape), then `(+K more)`. The count is always the true distinct total.

## Missing data: MFA unknown and never signed in
Missing values must not be read as a confirmed problem.

- **ID004 (privileged without MFA)** reports privileged Entra (`isPrivileged: true`) and admin
  Okta (`isAdmin: true`) accounts as critical. Explicit MFA `false` (Entra `mfaRegistered`,
  Okta `mfaEnrolled`) keeps the reason `Privileged account without MFA`, and evidence gains
  `"mfa": "false"`. A missing or null MFA field is unknown: ID004 fails closed for privileged
  and admin accounts, with the reason `Privileged account: MFA status unknown` and evidence
  such as `{"entra.mfaRegistered": null, "mfa": "unknown"}`. So an export that drops the MFA
  field cannot hide a critical finding. Non-privileged accounts with unknown MFA give no
  finding. A missing or null privilege flag (Entra `isPrivileged`, Okta `isAdmin`) still
  raises no finding. Enabled Entra accounts with a missing or null `isPrivileged` are listed
  in `privilege_unknown`, and the run is marked incomplete. ID004
  does not skip disabled privileged or admin accounts, as before. These records
  are also counted in the run details as `mfa_unknown`. No new rule id is added (ID006 is
  planned for the dormant privileged rule).
- **ID003 (stale login)** labels two cases separately, both with rule id ID003 and medium
  severity. Never signed in: the last sign-in field (Entra `lastSignInDateTime`, Okta
  `lastLogin`, Crowd `lastAuthenticated`) is missing, null, `""`, or the explicit `never`,
  `Never` or `NEVER`. The reason is `Never signed in: no recorded sign-in` and evidence has
  `"sign_in": "never"`. Stale: the last sign-in timestamp is older than `--stale-days` (default
  90, unchanged). The reason stays `Stale login: no authentication within the stale window`
  and evidence has `"sign_in": "stale"`. v0.2.x reported a missing, null or empty last sign-in
  as stale, and rejected an explicit `never` as an invalid timestamp. The loader accepts
  `never`, `Never` and `NEVER` only in the last sign-in fields. The accounts ID003 skips are
  unchanged (disabled accounts, Okta `STAGED`/`PROVISIONED`).
- The run details field `never_signed_in` counts the records ID003 evaluates that are never
  signed in.

## Exit codes
- `0`: success, with or without findings, including incomplete runs with missing export files
  (finding-based gating is planned for v0.6).
- `2`: usage errors (bad arguments or flag values, invalid or too early `--now`) and load errors
  (unreadable or unreachable exports, including dangling symlinks and symlink loops, oversized
  or malformed exports).
- `1`: only on an unexpected crash (uncaught exception); never returned on purpose.
