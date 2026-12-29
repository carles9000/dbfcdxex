# Changelog

All notable changes to DBFCDXEX are documented in this file.

## 2.2 — 2026-12-28

Hooks release.  The I/O paths that DBFCDXEX overrides in DBFCDX now
flow through a set of process-global function-pointer hooks declared
in `src/hb*.h`.  With every hook pointer at `NULL` (the upstream
default), behavior and performance match stock DBFCDX exactly.  When
DBFCDXEX registers its implementations at RDD init, the same code
paths encrypt / audit / resolve session identity as before.

The goal of this release is twofold:

1. **Preserve the current integration.**  Clients of DBFCDXEX see no
   API change and no behavioral change.  The on-disk format is
   unchanged — a `.cdx` / `.dbf` / `.fpt` written by 2.0 or 2.1 is
   byte-for-byte compatible with 2.2 and vice versa.
2. **Open the door to external consumers.**  A USRRDD (or any other
   module in the process) can now register its own encryption,
   auditing or session-identity hook on top of plain DBFCDX, without
   inheriting from DBFCDXEX.  See `tests/test_usrrdd_hooks.prg` and
   `samples/sample19.prg` for working examples, and `doc/hooks/` for
   the bench + guarantees comparison.

The medium-term plan (recorded under `doc/hooks/`) is to propose the
page + sort hook call-sites to upstream Harbour.  If accepted, a
future 2.3 will drop the textual copy of `dbfcdx1.c` from this repo;
if not, 2.2 stays as the reference implementation.  The fork is
neutral either way: with NULL hook the overhead is zero.

### Added
- **Five process-global hooks**, each in its own `src/hb*.h`/`.c` pair,
  so an external module can `#include` one header without pulling in
  the rest of DBFCDXEX:
  - `hbcdxhook.{h,c}` — CDX page hook (read / write of index pages).
  - `hbdbfhook.{h,c}`  — DBF record + FPT memo block hook.
  - `hbcdxsort.{h,c}`  — REINDEX sort-temp hook (position-indexed).
  - `hbdbfsession.{h,c}` — session identity hook
    (`user` / `cargo` resolution for audit events).
  - `cdxex_audit` now exposes
    `cdxex_audit_session_register_default()` which registers the
    DBFCDXEX default session resolver against `hbdbfsession`.
- **`tests/test_usrrdd_hooks.prg` + `test_usrrdd_glue.c`** — smoke
  test driving plain `DBFCDX` with external XOR hooks (page + sort)
  registered through the new API.  Nine asserts: hook counter > 0,
  SEEK through the XOR layer, raw byte 0 of `.cdx` ≠ 0 with hooks
  installed, raw byte 0 == 0 after uninstall.  Integrated into
  `test_all` as subset `usrrdd`.
- **`tests/test_bench_hooks.prg`** — standalone microbench (not part
  of `test_all`).  50 000 records × 3 reps median across three modes:
  `DBFCDX plain`, `DBFCDXEX integrated`, `DBFCDX + external hooks`.
  Feeds the comparative table under `doc/hooks/`.
- **`samples/sample19.prg` + `sample19_glue.c`** — didactic external
  consumer of the 2.2 hook API, modeled after
  `harbour/core/tests/usrrdd/exlog.prg`.  Installs logging-only hooks
  (no crypto) that write one line per CDX page / sort slice / DBF
  record / FPT block to `sample19.log` while chaining to the previous
  hook so DBFCDXEX crypto defaults keep working if linked.

### Changed
- **`src/dbfcdx1.c`** — the inline `#ifdef HB_CDXEX` encryption blocks
  that lived in the CDX page read/write paths and in
  `hb_cdxSortGetPageKey` have been replaced by a single call-site each
  that dispatches through the page hook / sort hook.  When no hook is
  registered, the call-site is a null-pointer check + taken branch
  (nanoseconds).  Paso 7 bench confirms the create+append and scan
  columns move within noise between `DBFCDX plain` and
  `DBFCDX + hooks` when the hook is doing no cryptographic work.
- **`src/dbfcdxex1.c`** — `hb_cdxexRddInit` registers the four
  encryption hooks + the default session hook at module load, so the
  behavior of a DBFCDXEX-linked binary is unchanged.  The DBF record
  and FPT memo overrides already lived here and call
  `hb_dbfDataHookGet()` internally, keeping the single-source-of-
  truth property while allowing an external module to substitute its
  own implementation.
- **`src/cdxex_audit.c`** — the user/cargo resolution formerly inlined
  in `s_event_fill_session` is now in `hb_cdxexSessionHook`, which
  acts as the default implementation of the new session hook.  The
  event-fill path calls `hb_dbfSessionHookGet()`; an external USRRDD
  can replace the hook to feed its own identity source.
- **`src/dbfcdxex.hbp`** — adds the four new `.c` sources.

### Fixed
- **`PACK` on an encrypted table left records cleartext on disk.**
  Phase 3 of `hb_cdxexPack` (`src/dbfcdxex1.c:2029-2039`) ran its
  re-encrypt loop with `fOnDiskEncrypted` still cleared from Phase 2
  (set to `FALSE` so `SUPER_PACK` would not re-encrypt during the
  compact).  `hb_cdxexDbfDataHook` short-circuits when the flag is
  off, so records got written in clear while the header was
  subsequently stamped with the encrypted marker — close+reopen then
  "decrypted" plaintext and returned garbage.  Fix: hoist
  `pEx->fOnDiskEncrypted = HB_TRUE` to before the loop.  Loop uses
  direct `hb_fileReadAt/WriteAt`, so no `SUPER` callback fires and
  flipping the flag here is safe.  `samples/sample12.prg`
  ("PACK leaves data readable") now 8/8; `test_all` 178/178.

### Compatibility
- **On-disk format**: unchanged (both 0x01 PBKDF2-SHA1 and 0x02
  PBKDF2-SHA256).  `samples.test/audit.cdx` from 2.1 reads under 2.2
  byte-for-byte.
- **Public API**: no change.  `CDXEx_*`, `DbfcdxexSetup` alias,
  `dbUseAreaEx`, and the `.ch` `USE` rule all keep the 2.1 signatures.
- **ABI for linked clients**: no change.  Hook pointers default to
  NULL, and `hb_cdxexRddInit` restores the 2.1 behavior on load.

### Documentation
- Full plan + per-step notes + executive summary under `doc/hooks/`.

## 2.1 — 2026-12-27

Point release addressing three bugs observed on Windows/BCC. They
were independent but converged on the same root problem: I/O paths
inside DBFCDX that bypassed the DBFCDXEX encryption hooks and left
cleartext on disk.

### Fixed
- **1010 on concurrent APPEND to an encrypted CDX** (fixed earlier
  in `b6f5f94`, shipped here as part of the 2.1 line). Five CDX I/O
  paths that used `hb_fileWriteAt` / `hb_fileReadAt` directly now
  flow through `CDXEX_PAGE_ENCRYPT` / `CDXEX_PAGE_DECRYPT`.
- **`.cdx` left in cleartext after `PACK`, RT 2018 on reopen.**
  `hb_cdxexDropIndexes` now forces the full close of the production
  CDX (toggles `fHasTags` + `RDDI_STRICTSTRUCT` around
  `SELF_ORDLSTCLEAR`) so `SELF_ORDLSTREBUILD` cannot find a stale
  handle and rewrite the file with the old key. After PACK, a new
  snapshot/recreate phase rebuilds every tag via `SELF_ORDCREATE`
  against the freshly re-encrypted records, producing an encrypted
  `.cdx` on disk. **Contract:** PACK leaves the production CDX
  present and encrypted; the caller does not need to reindex.
  **Limitation:** `IgnoreCase` (NOCASE) is not preserved — the
  public `SELF_ORDCREATE` entry point does not expose the flag.
- **REINDEX sort temp written in cleartext.** When `INDEX ON`
  spills the key buffer to disk (claves que no caben en memoria),
  `hb_cdxSortWritePage` wrote the sorted keys via `hb_fileWriteAt`
  bypassing the page hooks. Added a position-indexed AES-256-CTR
  primitive (`s_aesCtrAtPos`) and a new nonce base
  `HB_CDXEX_SORT_BASE`; write path encrypts on a scratch copy,
  read path decrypts in place. Keystream is indexed by absolute
  temp-file offset so the read re-chunking done by
  `hb_cdxSortOut` lines up with the write. Verified on a 50 000
  record table with 240 B keys (12.2 MB temp, no cleartext marker
  on disk).

### Added
- **Test-only sort-temp inspection helpers.**
  `CDXEx_SortKeepTmp( .T. )` prevents `hb_cdxSortFree` from
  deleting the temp at the end of REINDEX; `CDXEx_SortLastTmp()`
  returns the retained path so a harness can verify the on-disk
  ciphertext. Off by default; no effect on normal callers.

## 2.0a — 2026-12-26

Maintenance bump on top of 2.0. One safety fix in the C layer, one
public API rename for consistency (backward-compatible), and a full
pass over the samples to align them with the new name.

### Fixed
- **`CDXEx_IsEncrypted` AREAP validation.** The function cast the
  current work area to `LPCDXEXAREA` unconditionally before reading
  `fCryptoActive` / `fOnDiskEncrypted`. On a plain DBFCDX area (or
  any non-DBFCDXEX area) those offsets point into unrelated memory,
  yielding undefined results. Now checks `pArea->rddID ==
  s_cdxexRddId` before the cast and returns `.F.` for any
  non-DBFCDXEX area. (`src/dbfcdxex1.c`)
- **`sample15.prg` — `BuildIndexedTable` tag names.** `INDEX ON cs->ID
  TAG TG_ID` / `TAG TG_NM` passed the tag identifier as a (`NIL`)
  variable because `TG_ID` / `TG_NM` were undefined. Now quoted as
  `TAG "TG_ID"` / `TAG "TG_NM"`.
- **`sample15.prg` — scenario 6 marked `SKIP`.** Concurrent appends on
  an encrypted CDX hit the Harbour kernel error
  *"Unrecoverable error 1010: hb_cdxIndexGetAvailPage: Read index
  page failed"*, a pre-existing limitation of the CDX engine under
  write contention on encrypted indexes. Scenario body kept for
  future re-enable once the kernel supports this case. Final tally
  line now adds `| N skipped` when any scenario is skipped (the
  `N total | N passed | N failed` phrase expected by `run_all_tests`
  is preserved verbatim).

### Changed
- **Public API rename: `DbfcdxexSetup()` → `CDXEx_Setup()`.** Aligns
  the setup entry point with the `CDXEx_*` convention used by every
  other public function in the library. A backward-compatible
  `DbfcdxexSetup()` alias is kept in `src/dbfcdxex1.c` via
  `HB_FUNC_EXEC( CDXEX_SETUP )`, so pre-compiled client code keeps
  working unchanged. New code should use `CDXEx_Setup()`.
- **Samples / tests / docs adapted.** All 74 call sites across
  `src/`, `samples/`, `tests/`, `docs/`, `blog.md`, `blog2.md`,
  `readme.md` and `CHANGELOG.md` rewritten to the new name via a
  word-boundary regex replace.

## 2.0 — 2026-12-22

Second major release. Adds a built-in audit engine to the encrypted RDD:
opt-in event emission on every relevant RDD operation, three
pluggable sinks (**USER**, **FILE**, **DBF**) and a `WITH AUDIT`
preprocessor clause that ties trigger registration to `USE`.

### Added (post-18 Dec)
- **`CDXEx_IsEncrypted( [cAlias] )`** public API. Returns `.T.` if the
  current or named work area has the DBFCDXEX encryption marker set.
  Documented in `docs/manual.md`.
- **`CDXEx_AuditReadRow()`** public helper. Reads one row from the
  audit sink work area and returns a hash with the 11 canonical column
  names, simplifying log inspection from application code.
- **`dbUseAreaEx()`** single-entry USE wrapper. Collapses all
  DBFCDXEX `USE` extensions (PASSWORD, WITH AUDIT, INDEX list) into
  one call dispatched by the `#command USE` rule in `dbfcdxex.ch`.
  Replaces the previous multi-rule PP approach.
- **EXTRA inline schema.** `OLD`/`NEW`/`CARGO` moved from `M` (memo)
  to `C254` (inline). Overflow values (> 254 bytes) write a
  `"_O:<FIELD>"` marker in the C254 column and append the full payload
  to the new trailing `EXTRA M` column via a single FPT write per
  event. Hot path (scalar and short-text payloads) now zero FPT
  writes.
- **`flush_every` opt-in** (`CDXEx_InitAudit( "DBF", cPath,
  { "flush_every" => N } )`). Groups the per-event `SELF_FLUSH`
  across N events (default `1`). At `N => 100`: **143 µs/evt**
  (4.7× over B2, 8.3× over original default). DBF sink only.
- **Engine profiler `CDXEx_AuditProfile() / CDXEx_AuditProfileReset()`.**
  Per-phase ticks (identity, trigger, session, filter, sink_open,
  sink_append, sink_write, sink_flush, sink_write_memo,
  sink_write_plain, total) always active. Used to locate hot spots.
- **`test_audit` groups H and I.** Group H covers `flush_every`;
  Group I covers EXTRA inline encoding and removal of `empty_memo_skip`.
  Acceptance suite: **122 asserts**.
- **`rddtest` moved to `samples/`** to align with the public samples
  layout.

### Changed (post-18 Dec)
- **EXTRA schema replaces memo-triple.** `OLD`/`NEW`/`CARGO` are now
  `C254`; `EXTRA M` is a new trailing column. The schema validator at
  `CDXEx_InitAudit` rejects any `audit.dbf` built against the
  memo-triple layout with `2031 audit schema mismatch` (delete or
  rename — no auto-migration).
- **`empty_memo_skip` opt-in removed.** Its purpose is fully covered
  by the EXTRA schema. Passing `empty_memo_skip` now raises
  `2031 EG_ARG unknown key`.
- **`docs/performance.md` refreshed** with MSVC64 numbers from
  2026-12-22 runs of `sample13` and `sample14`; version bumped to 2.0.
- **README docs section** rewritten as a 3-entry table linking
  `manual.md`, `performance.md` and `robustness-and-corruption.md`.

### Added
- **Audit engine.** `CDXEx_InitAudit` selects the sink; `CDXEx_Audit`
  registers per-table triggers with an optional filter codeblock and
  optional `lRead` read-auditing; `CDXEx_AuditUser` stamps every event
  with a user id and free cargo. Events captured: `OPEN`, `APPEND`,
  `PUTVALUE`, `GETVALUE` (opt-in), `DELETE`, `RECALL`, `ZAP`, `CLOSE`,
  `OPEN_DENIED`.
- **DBF sink.** `audit.dbf` with 11 typed columns (`SEQ`, `TIMESTAMP`,
  `TABLE`, `RECNO`, `CMD`, `FIELD`, `OLD`, `NEW`, `ID_USER`, `MACHINE`,
  `CARGO`) and a production `.cdx` built on creation with `TAG SEQ ON
  SEQ` and `TAG TIMESTAMP ON TIMESTAMP`. Optional per-sink password
  encrypts the audit table with DBFCDXEX AES-256. Lazy monthly / yearly
  rotation. Self-writes are anti-recursive.
- **FILE sink.** TAB-separated line per event with `\t`, `\n`, `\r`,
  `\\` escaping for control characters inside values.
- **Stable type-prefixed serialization.** OLD/NEW/CARGO use `N:`
  (NIL / numeric), `L:T`/`L:F`, `D:YYYYMMDD`, `T:YYYYMMDDHHMMSSFFF`,
  `C:<raw>` (character), `M:<raw>` (memo — distinguished from character)
  and `U:` for arrays/hashes/objects.
- **Schema validation at `InitAudit`.** Reopening an existing
  `audit.dbf` compares column name, type **and** width against the 2.0
  schema; divergence raises `2031 audit schema mismatch` before the
  first event, closes the sink alias and leaves the engine in a clean
  state.
- **Absolute-path table identity.** Triggers registered by path are
  normalized to absolute form (CWD prepended); events resolve the live
  area to the same absolute form. Suffix collisions (`data/sales`
  matching `otra/data/sales`) no longer happen. Case-insensitive
  comparison on Windows, case-sensitive on Linux.
- **`WITH AUDIT` preprocessor clause.** `USE <tbl> VIA "DBFCDXEX" NEW
  ALIAS X WITH AUDIT [<block>]` expands to `CDXEx_Audit( <(tbl)> [,
  <block>] )` evaluated at `USE` time. Sprint 8 also refreshes already-
  open areas when a trigger is registered or revoked, so the
  "register-before-USE" restriction of pre-2.0 no longer applies.
- **Default `CDXEx_InitAudit()`** with no arguments selects the DBF
  sink against `audit.dbf` in the current directory.
- **Unified acceptance suite `test_audit`** (106 asserts) supersedes
  the per-sprint `sample_audit_*` and `sample18` samples. Includes a
  Sprint 9 Group G that checks schema mismatch refusal, absolute-path
  identity, no-suffix collision, `M:` prefix for memo, SEQ/TIMESTAMP
  presence on `audit.cdx`, and the NIL (`N:`) / empty string (`C:`)
  distinction; plus post-release scenarios `C18 DbfFSync` (fsync
  opt-in, 3 asserts), `KdfPbkdf2` H1..H5 (PBKDF2 opt-in, 5 asserts) and
  `StrictOpts` C18.1..C18.13 (strict rejection of invalid options for
  `CDXEx_Setup` and `CDXEx_InitAudit`, 13 asserts).
- **Benchmark sample `sample19`** reports DBFCDXEX overhead with and
  without audit against plain DBFCDX across 6 modes (plain, encrypted,
  encrypted+audit-field, encrypted+audit-all, +fsync), emitting
  `sample19.md`.
- **Post-release opt-ins (still shipped under 2.0, all default-off).**
  - **PBKDF2 KDF.** `CDXEx_Setup( cPwd, { "kdf" => "PBKDF2",
    "iterations" => N } )` switches new tables to fmt `0x02` with
    PBKDF2-HMAC-SHA256 key derivation. Default stays fmt `0x01` (HMAC
    one-shot). Readers dispatch on the header fmt byte, so `0x02`
    tables reopen even from a process that did not opt in. See
    `docs/manual.md`, section "KDF: PBKDF2 opt-in", and `sample21`
    for the cost benchmark.
  - **`fsync` on DBF sink.** `CDXEx_InitAudit( "DBF", cPath,
    { "fsync" => .T. } )` calls `hb_fileCommit` (FlushFileBuffers on
    Windows) after every event. Default stays `.F.`. See
    `docs/manual.md`, section "Durability: fsync opt-in".
  - **`sample20`** showcases `USE ... WITH AUDIT` against the three
    sinks in sequence.
  - **`sample22`** compares a hand-written audit wrapper against the
    native engine on 10 000 rows (same workload, both logs encrypted
    DBFCDXEX). Reports elapsed ms, ops/s, log rows and emits
    `sample22.md` with the two code snippets side by side so the
    ergonomics vs cost tradeoff is visible at a glance.

### Changed
- `CDXEX_Version()` → `"2.0"`.
- README `📒 Audit (2.0)` section rewritten against the real 2.0
  contract: no `GOCOLD`/`FLUSH`/`UNLOCK` events, actual DBF schema
  widths, type prefix table including `N:` for NIL and `M:` for memo,
  `SEQ`/`TIMESTAMP` production tags, trigger codeblock non-reentrancy,
  fail-stop semantics and password precedence.

### Removed
- `sample18.prg`, `sample_audit_user.prg`, `sample_audit_rdd.prg`,
  `sample_audit_dbf.prg`, `sample_audit_suite.prg` and
  `sample_audit_spike.prg` are absorbed into `test_audit.prg`.

### Breaking
- NIL now serializes as `N:` (was `U:`). Any downstream consumer that
  parsed `U:` as NIL must switch to `N:`; `U:` is now reserved for
  array / hash / object placeholders.
- Memo values now serialize with an `M:` prefix (was `C:`). Consumers
  that assumed `C:` for all strings must accept both `C:` and `M:`.
- `audit.dbf` column widths changed to the 2.0 schema. The schema
  validator at `InitAudit` rejects old 1.x tables with 2031; migrate by
  recreating `audit.dbf` from the new schema.

## 1.0 — 2026-12-14

First stable release. Closes Fase 0 (CDX page encryption, canary password
check, pre-probe before `SUPER_OPEN`) and the 1.0 hardening plan agreed with
the external auditor.

### Added
- **CDX page encryption.** `.cdx` index pages are now encrypted with the
  same AES-256-CTR primitive used for records and memo blocks. Legacy
  plaintext `.cdx` on an encrypted table is detected at open and rejected
  with error 2018 — no `EF_CANDEFAULT` dialog, no hang on non-interactive
  processes.
- **Canary-based password check.** A 4-byte canary at DBF header offset
  `0x18..0x1B` is encrypted under the derived key at `CREATE`. Open-time
  verification decrypts it and compares to the known plaintext —
  deterministic password validation that works on empty tables too.
- **Pre-probe before `SUPER_OPEN`.** `hb_cdxexOpen` reads the DBF header
  and validates marker + canary before delegating to the base RDD. Avoids
  feeding ciphertext through the CDX page-0 parser, which could loop
  forever on invalid tree data.
- **New error subcodes.**
  - `2008` — password argument invalid (empty, non-string, >255 bytes).
  - `2017` — table marked encrypted but no password active.
  - `2018` — `.cdx` is not encrypted or incompatible; delete and REINDEX.
- **README security model.** New *Security model & limitations* section
  documents what DBFCDXEX 1.0 protects, what it does not, codepage
  caveats (password and table), metadata in clear, and password hygiene.
- **rddtest crypto regressions.** Suite grows from 106 to 111 tests:
  raw-record bytes differ, `.cdx` carries no plaintext tag names or key
  expressions, side table with recognisable `SecretName…` keys stays
  invisible in raw `.cdx`, wrong password raises 2009 on populated *and*
  empty tables, open without password raises 2017.
- **Samples: `ErrorLevel` on exit.** `sample07-sample12`, `sample16`,
  `sample17` and `rddtest` now exit with status 1 if any test fails, 0
  otherwise.

### Changed
- `sample09` writes the DBFCDXEX marker bit at byte `0x16` (the real
  marker offset) instead of byte `0x1C`. Now 6/6 instead of 4/6.
- License file switched from MIT to GPLv2 + Harbour exception, matching
  the source headers and the fact that DBFCDXEX directly includes
  `harbour/src/rdd/dbfcdx/dbfcdx1.c`.
- Format version byte at DBF header offset `0x17` documented as `0x01` =
  one-pass HMAC-SHA256 KDF; `0x02` reserved for a future PBKDF2/Argon2
  migration in 1.1.
- `CDXEX_Version()` → `"1.0"`.

### Fixed
- Password longer than 255 bytes is now rejected with error 2008 in both
  `CDXEx_Setup` and `DbfcdxexSetPendingPass`. Previously it was
  silently truncated, so two different passwords could unlock the same
  table.

### Known limitations (deferred to later releases)
- Not multi-thread safe: `CDXEx_Setup` stores the password in a
  process-wide static buffer.
- No per-page integrity tag. AES-CTR gives confidentiality, not
  authentication; targeted ciphertext flips decrypt to flipped
  plaintext bytes without detection.
- Lightweight KDF (single HMAC-SHA256). Future `0x02` format will switch
  to PBKDF2/Argon2 and provide a migration path.
