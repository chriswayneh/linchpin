# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow SemVer.

## [0.3.0] - Unreleased

### Breaking
- JSON output schema 1 to 2: the top level is now an object with the run details and a
  `findings` list. In schema 1 (v0.1.x and v0.2.x) the top level was the bare findings list.
  Consumers that iterate the JSON document must read `document["findings"]`.
- CSV output starts with `#` comment lines carrying the run details, before the header row.
  Readers must skip them, e.g. `pandas.read_csv(path, comment='#')`, or delete the `#` rows in
  a spreadsheet.
- CSV run-details `#` comment lines are written as one CSV cell each through `csv.writer`. To
  keep each line starting with `#` (so `pandas.read_csv(path, comment='#')` still skips it),
  the characters that would make `csv.writer` quote the line or split it into cells (`,` and
  `"`) are escaped as `\u002c` and `\u0022` (CR and LF as `\u000d` and `\u000a`). For
  example `# missing_sources: entra\u002c okta`. If the text after `# ` starts with `=`, `+`,
  `-` or `@`, it is prefixed with `'` (formula guard).

### Added
- Paging, order-aware check (Red Team L1): besides the order-independent rule (exactly one
  page without an `@odata.nextLink` per chain), the pages are walked in read order
  (`entra.json` first, then the extra pages). If exactly one page has no `@odata.nextLink` but
  a later page still has one, the reason
  `entra users (paging incomplete: page after terminal page has @odata.nextLink)` is added
  (same wording for the MFA report chain), so `incomplete` is `true`. Extra pages are now
  ordered naturally (digit runs compared by value), so `entra-users-2.json` comes before
  `entra-users-10.json` and numbering from 1 to 10 gives no false positive.
- `privilege_unknown` identifiers are now the `userPrincipalName`, followed by ` (mail)` only
  when `mail` differs from it ignoring case. Capping and escaping are unchanged.
- `short_repr` truncation keeps the closing quote after the `...` (`'abc...'`), still within
  the 64-character cap.
- Unknown privilege is visible: the additive run-details fields `privilege_unknown`
  (`count` and `values`, capped at 20 values of 64 characters, `ascii()`-escaped, like
  `unknown_okta_statuses`) and `privilege_unknown_disabled` (a count). `privilege_unknown`
  lists the enabled Entra accounts (`accountEnabled` true or null) whose `isPrivileged` is
  missing or null: all of them when no MFA registration report is supplied, users missing from
  a supplied report, and rows with `isAdmin` null. No per-account findings are added. The run
  is incomplete, with `entra mfa report missing (ID004 not evaluated)` or
  `entra mfa report: N enabled user(s) missing (ID004 not evaluated)` in `incomplete_reasons`.
  Disabled accounts with unknown privilege are only counted. The simple `entra.json` array is
  affected only where its own `isPrivileged` is missing or null (reason
  `entra isPrivileged missing or null: N enabled user(s) (ID004 not evaluated)`).
- Page chains are checked regardless of file order: each chain needs exactly one page without
  an `@odata.nextLink`. The paging reasons now say why:
  `entra users (paging incomplete: every page has @odata.nextLink)` or
  `entra users (paging incomplete: N pages have no @odata.nextLink)` (same for the report).
  This replaces the last-page-in-read-order rule.
- Load errors that repeat a value from an export cut it to 64 characters with `...`, keeping
  `repr()` escaping.
- A stderr warning names files in `--data DIR` whose names differ from an export file name
  only in letter case, because they are not read.
- Output schema stays 2; the new run-details fields are additive.
- Unfinished Entra page chains mark the run incomplete: if the last page of the Graph users
  export or of the MFA registration report (in read order) still has an `@odata.nextLink`,
  `incomplete` is `true` and the new additive run-details list `incomplete_reasons` contains
  `entra users (paging incomplete)` and/or `entra mfa report (paging incomplete)`. The list is
  empty otherwise, and is in every format: JSON array, CSV `#` comment line and Markdown row,
  and inside the table's `incomplete` line. The stderr warning for an unfinished chain is kept;
  its wording now says "the last page has @odata.nextLink" instead of "every page has". The
  "incomplete run: missing export file(s)" warning is still printed only when a file is
  missing. Output schema stays 2.
- Real Entra exports: `entra.json` may now be Microsoft Graph output saved to files, the
  `GET /users` envelope (`entra.json` plus `entra-users-<name>.json` pages) and the
  `reports/authenticationMethods/userRegistrationDetails` report (`entra-mfa.json` plus
  `entra-mfa-<name>.json` pages). The simple array format keeps working. Detection is strict:
  mixed or invalid shapes, unexpected keys, wrong types, bad timestamps, unsupported file names
  and more than 100 Entra files are load errors (exit 2). No network calls are made and
  `@odata.nextLink` is never followed. Users join report rows on `id`, else
  `userPrincipalName`, case-insensitively. `isMfaRegistered` sets `mfaRegistered` and the
  report's `isAdmin` sets `isPrivileged`. The last sign-in is
  `signInActivity.lastSuccessfulSignInDateTime` when present, else the later of `lastSignInDateTime` and
  `lastNonInteractiveSignInDateTime`; null is never signed in. A user missing from the report
  has unknown MFA and privilege. `identity` prints stderr warnings for gaps (no report, users
  missing from it, report rows with no user, no `signInActivity`, an unfinished page chain).
  Every Entra file is listed in `sources` with its SHA-256. Output schema stays 2.
- Run details in every output format: `schema_version` (2), `tool_version`, `run_time`,
  `incomplete`, `missing_sources`, and `sources` (provider, file name and SHA-256 for each
  source read). `run_time` is the reference time the rules used (`--now`, else the demo epoch,
  else the current UTC time), UTC ISO 8601 in whole seconds. With `--data`, the SHA-256 is of
  the file bytes; with `--demo`, of the generated source's canonical JSON.
- Missing export files in `--data DIR`: one stderr warning
  (`linchpin: warning: incomplete run: missing export file(s): ...`) and `incomplete: true`
  with the missing providers. The exit code stays 0.
- `unknown_okta_statuses` in the run details of every output format: the sorted distinct raw
  Okta `status` values that are not one of Okta's eight documented statuses after normalizing,
  shown safely with `ascii()`, plus a count (JSON: `{"count": N, "values": [...]}`; table, CSV
  and Markdown: `0` or `N: ` plus the values). When there are any, one stderr warning per run
  lists them. Output schema stays 2.
- Note for consumers that validate strictly: output schema 2 also gains this additive
  `unknown_okta_statuses` field (top level in JSON, a run-details line in table, CSV and
  Markdown). `schema_version` stays `2`. A strict schema that rejects unknown fields must add
  it.
- The unrecognized-values list is capped in the run details (all formats) and in the stderr
  warning: at most 20 distinct values, each shown with `ascii()` and truncated to at most 64
  characters (ending in `...` when cut, never inside a backslash escape), followed by
  `(+K more)` when more values exist. JSON `count` is always the true distinct total; in JSON
  `(+K more)` is the last element of `values`.
- The unrecognized-Okta-status stderr warning names ID002 only for `identity`. For `signals`,
  which does not run ID002, the warning ends after
  `not one of Okta's 8 documented statuses after normalizing (NFKC, strip, uppercase)`.

- `mfa_unknown` and `never_signed_in` counts in the run details of every output format (top
  level in JSON, a run-details line in table, CSV and Markdown). `mfa_unknown` counts
  privileged Entra (`isPrivileged: true`) and admin Okta (`isAdmin: true`) records whose MFA
  field is missing or null. `never_signed_in` counts Entra, Okta and Crowd records that ID003
  evaluates whose last sign-in is missing, null, `""` or the explicit `never`, `Never` or
  `NEVER`.
- Note for consumers that validate strictly: output schema 2 also gains these additive
  `mfa_unknown` and `never_signed_in` fields. `schema_version` stays `2`. A strict schema that
  rejects unknown fields must add them.
- The loader accepts the explicit values `never`, `Never` and `NEVER` in the last sign-in
  fields (Entra `lastSignInDateTime`, Okta `lastLogin`, Crowd `lastAuthenticated`) as never
  signed in. Other non-ISO strings, and `never` in a leave date or event timestamp, are still
  load errors (exit 2).

### Changed
- Table and Markdown output show a run-details block first (see Added).
- ID004 (privileged without MFA) fails closed for privileged Entra and admin Okta accounts
  whose MFA field (Entra `mfaRegistered`, Okta `mfaEnrolled`) is missing or null: it reports
  them as critical ID004 with the reason `Privileged account: MFA status unknown`, and evidence
  such as `{"entra.mfaRegistered": null, "mfa": "unknown"}` (Okta: `okta.mfaEnrolled`). So an
  export that drops the MFA field cannot hide a critical finding. Explicit `false` keeps the
  reason `Privileged account without MFA`, and its evidence gains `"mfa": "false"`.
  Non-privileged accounts with unknown MFA give no finding. A missing or null privilege flag
  (Entra `isPrivileged`, Okta `isAdmin`) still raises no finding. Enabled Entra accounts with
  a missing or null `isPrivileged` are listed in `privilege_unknown`, and the run is marked
  incomplete. These unknown-MFA privileged and
  admin records are also counted in the run details as `mfa_unknown`. No new rule id is added.
- ID003 labels never signed in separately from stale, with the same rule id, medium severity
  and `--stale-days` threshold. A missing, null, empty or explicit-never last sign-in has the
  reason `Never signed in: no recorded sign-in` and evidence `"sign_in": "never"` (v0.2.x:
  "Stale login"). A last sign-in older than `--stale-days` keeps the reason
  `Stale login: no authentication within the stale window` and adds evidence
  `"sign_in": "stale"`. The accounts ID003 skips are unchanged.
- Okta statuses: ID002 now fires for the disabled statuses `SUSPENDED` and `DEPROVISIONED`,
  and fails closed for unrecognized statuses (see below). The live statuses
  `PASSWORD_EXPIRED`, `LOCKED_OUT` and `RECOVERY` and the not-yet-active statuses `STAGED` and
  `PROVISIONED` no longer count as disabled in Okta (v0.2.x: any non-null status other than
  `ACTIVE`). ID003 (stale login) now also checks `PASSWORD_EXPIRED`, `LOCKED_OUT`, `RECOVERY`,
  unknown and unrecognized values; it still skips `STAGED`, `PROVISIONED`, `SUSPENDED` and
  `DEPROVISIONED`. Demo: `identity --demo` reports 11 findings (was 13); the two ID002 findings
  for the STAGED duplicate `hugo.adams` are gone, and ID005 still reports the duplicate.
- Okta status matching normalizes each non-null status first: Unicode NFKC, surrounding
  whitespace stripped, uppercased. So `suspended`, ` Suspended ` and the fullwidth form match
  `SUSPENDED`. ID002 evidence lists known disabled statuses in normalized form.
- Okta statuses, fail closed: a non-null status that is still not one of the eight documented
  statuses after normalizing (for example `""`, `DELETED` or a Cyrillic lookalike of
  `SUSPENDED`) is unrecognized. ID002 treats it as possibly disabled, so it fires if the app
  account is active, as any non-null non-`ACTIVE` status did in v0.2.x. The finding's reason
  says the status was unrecognized and shows it with `ascii()`; its evidence lists these raw
  values under `okta.status_unrecognized`. A null or missing status is still unknown and never
  fires ID002.

### Fixed
- An export that is present but unreachable is no longer reported as missing with exit 0. A
  dangling symlink, a symlink loop, or a permission error on the export is a load error
  (exit 2) with a clear message. Only an absent directory entry counts as missing.

## [0.2.1] - 2026-10-15

### Fixed
- ID002: a duplicate Entra/Okta record can no longer hide a disabled account. Every duplicate is
  checked and ID002 fires if any is disabled, whatever the file order (0.2.0 used only the
  first record). The demo now shows ID002 for the duplicate Okta user.
- SIG001 ignores events after `--now`, matching SIG002.
- ID003/ID004 findings are labeled with the identifier the source correlates on (Entra
  `mail`/`userPrincipalName`, Okta `email`/`login`), not a stray `email` field.
- Table output caps column padding at 60 characters; one long value no longer pads every row
  (longer values are shown in full, never truncated).
- SIG002 indexes events by email once instead of scanning all events per leaver.
- Loader re-checks the opened file descriptor (non-blocking open + fstat), so a path swapped
  for a FIFO after the `is_file()` check is refused instead of blocking.

### Changed
- JSON/CSV output: ID005 evidence key `used_for_matching` is renamed `first_index` (the index
  of the first duplicate in file order; informational only).
- ID002 evidence values are lists of every disabled value across duplicate records,
  deduplicated and sorted, e.g. `"okta.status": ["DEPROVISIONED", "SUSPENDED"]` and
  `"entra.accountEnabled": [false]` (were single values).

### Docs
- README: duplicate policy updated; missing export files make results incomplete.

## [0.2.0] - 2026-10-15

### Added
- ID005 (medium): duplicate identity. When several records in one export (Entra, Okta, Crowd
  or Bitbucket users) normalize to the same email, one finding lists every duplicate record
  (index and identifier/status fields) and `used_for_matching`.
- `--format markdown`: a report with summary counts by severity and by rule, then a findings
  table. Cells strip control characters and line separators, entity-escape `&`, `<`, `>`,
  backslash-escape Markdown syntax including `|`, and write `:`, `.`, `/`, `@` as character
  references so GFM and linkify renderers produce no autolinks, links or images.
- Demo data includes a duplicate Okta record so ID005 appears in `identity --demo`.

### Changed
- U+2028/U+2029 (Unicode line/paragraph separators, Zl/Zp) are treated as control characters:
  rejected in identity fields and stripped from all output formats.
- Duplicate policy: the first record in file order is used for Entra/Okta matching (was a
  silent last-record-wins). This can change ID002 results for exports with duplicates.
- ROADMAP: v0.2 is the duplicate-identity and Markdown work; later phases renumbered (real
  exports v0.3, correlation v0.4, rules config v0.5, CI gating v0.6, reporting v0.7).

## [0.1.2] - 2026-10-15

### Fixed
- MFA, privilege, enabled and active flags (`mfaRegistered`, `isPrivileged`, `accountEnabled`,
  `mfaEnrolled`, `isAdmin`, `active`) must be JSON booleans or null; a string such as
  `"false"` was treated as true. Other types now raise a clear error (exit 2).
- Every identifier field the rules read (`email`, `mail`, `userPrincipalName`, `login`,
  `name`, `username`) is type- and control-character-checked in every export, so a record such
  as `{"mail": "a@x.com", "email": 42}` exits 2 instead of crashing. Display names skip
  non-string values.
- Okta `status` must be a string or null (with the control-character check); other types exit 2.
  A null or missing Okta `status` or Entra `accountEnabled` is treated as unknown: it no longer
  fires a false ID002 or drops the account from ID003. A null Crowd `active` also stays in
  ID003 (ID003 covers Entra, Okta and Crowd only).
- Any `UnicodeError` while decoding an export (not only `UnicodeDecodeError`) exits 2.

## [0.1.1] - 2026-10-15

### Security (Red Team review)
- Control-character checks now cover Unicode categories Cc, Cf and Cs: C1 controls
  (U+0080–U+009F, including CSI U+009B), bidi overrides/isolates (U+202A–U+202E,
  U+2066–U+2069), zero-width characters and unpaired surrogates. Identity fields containing
  them are rejected (exit 2) with the code point named, e.g. `contains U+200D`; table and CSV
  output strip them.
- Invalid UTF-8, deeply nested JSON (RecursionError), integer literals over Python's
  int digit limit (ValueError) and timestamps with extreme UTC offsets (OverflowError) now
  raise a clear `LoadError` (exit 2) instead of a traceback.
- Exports must be regular files (directories and devices such as a symlink to `/dev/zero`
  are refused). At most 200 MB + 1 byte is read, so oversized files are refused without
  trusting `st_size`; read errors (OSError) exit 2.
- `--now` values that overflow, are too early for the stale/leaver window, or are too early
  to generate `--demo` data (which is dated up to ~200 days before `--now`), are rejected
  with exit 2.
- Demo timestamps zero-pad years below 1000 so they round-trip through the parser.
- CSV formula-injection guard ignores leading whitespace (e.g. `" =cmd"`).

### Added
- `SECURITY.md` describing private vulnerability reporting.

## [0.1.0] - 2026-10-15

### Added
- `linchpin identity` command: ID001 orphaned app account, ID002 disabled in IdP but active
  in app, ID003 stale login, ID004 privileged without MFA.
- `linchpin signals` command: SIG001 off-hours mass repo access, SIG002 recent-leaver activity.
- `--demo` seeded, deterministic fake exports across Entra ID, Okta, Atlassian Crowd, Bitbucket.
- `--data DIR` loader for `entra.json`, `okta.json`, `crowd.json`, `bitbucket.json`.
- Explainable findings (`rule_id`, `severity`, `user`, `source`, `reason`, `evidence`).
- Output formats: table, JSON, CSV (CSV cells guarded against formula injection).
- Tooling: pytest with branch coverage and hypothesis (fail-under 85), ruff, mypy (strict),
  bandit, pip-audit.

### Fixed (QE review of PR #1)
- Invalid timestamps in `--data` exports raise a clear error naming file and field (exit 2).
- Export entries must be JSON objects; Bitbucket `users`/`events` must be arrays.
- SIG002 evidence ignores missing/`None` repo values (previously crashed sorting).
- mypy error in repo collection fixed via `isinstance` narrowing.
- `--stale-days` and `--mass-threshold` must be >= 1; `--leaver-window-days` >= 0.
- Accounts with empty emails are no longer correlated with each other; their ID003/ID004
  findings show the lowercased login, name, or username instead, else `(no email)`.
  Signals skip anonymous data: SIG001 never merges events without an email, and SIG002
  never matches a leaver without an email, so no SIG finding has an empty user.
- Non-string email/identity fields in exports raise a clear error (exit 2).
- CSV output strips control characters (NUL crashed the csv writer on Python 3.10).
- IdP correlation normalizes before choosing: a blank/whitespace `mail` (Entra) or `email`
  (Okta) falls back to `userPrincipalName` / `login` instead of dropping the account.
- SIG002 fires only for leave dates within `[now - window, now]` and events strictly after
  the leave date and not after `now`; future leave dates or events never fire.
- SIG001 `first`/`last` and SIG002 `last_event` are chosen by parsed UTC time, not string
  order, so mixed UTC offsets are reported correctly.
- Control characters in identity fields are rejected on load (exit 2); table output also
  strips them as defense against terminal escape injection.
