# DBFCDXEX Samples

Developer-facing samples that teach how to use the RDD.
Internal benchmarks, acceptance tests and probes (`test_audit`,
`rddtest`, `sample19`, `sample21`, `sample22`, `sample22b/c/d`) live
under `tests/` and are not part of this list.

All samples share the same base structure and password for samples 01-08.
Each sample is self-contained and creates the data it needs.

**Build & run any sample:**
- Windows MSVC64: `go_msvc64 sampleXX`
- Windows MinGW64: `go_mingw64 sampleXX`
- Linux/WSL: `./go_gcc.sh sampleXX`

To pass arguments: on Windows build first (`go_msvc64 sampleXX`) then run `sampleXX.exe [args]`; on Linux `./go_gcc.sh sampleXX [args]`.

---

## sample01 - Encrypt a plain DBF table

**Build & run:** `go_msvc64 sample01`

1. Creates a plain `clientes.dbf` via DBFCDX.
2. Opens via DBFCDXEX and calls `CDXEX_EncryptTable()` to encrypt in-place.
3. Verifies the on-disk marker with `CDXEX_IsTableEncrypted()`.

Leaves `clientes.dbf` encrypted. Run sample02 next.

---

## sample02 - Transparent read/write on an encrypted table

**Build & run:** `go_msvc64 sample02`

1. Ensures `clientes.dbf` is encrypted (auto-encrypts if needed).
2. Rebuilds the CDX index with `INDEX ON`.
3. Reads all records (decryption transparent), appends a new one (encryption transparent).
4. Seeks via CDX to verify index operations work on encrypted data.

---

## sample03 - Decrypt a table back to plain DBF

**Build & run:** `go_msvc64 sample03`

1. Opens encrypted table via DBFCDXEX, calls `CDXEX_DecryptTable()`.
2. Re-opens as plain DBFCDX (no password) and reads all records.

Leaves `clientes.dbf` as a normal DBF readable by any driver.

---

## sample04 - Diagnostics: CDXEX_Info() and CDXEX_IsTableEncrypted()

**Build & run:** `go_msvc64 sample04`

Shows what the diagnostic functions return across three states:

| State | IsTableEncrypted | Info() |
|---|---|---|
| Plain table, opened as DBFCDX | `.F.` | "No DBFCDXEX area selected" |
| Encrypted, opened as DBFCDXEX | `.T.` | engine/key/records info |
| Encrypted, opened as plain DBFCDX | `.T.` | "No DBFCDXEX area selected" |

---

## sample05 - ADS-equivalent pattern

**Build & run:** `go_msvc64 sample05`

1:1 mapping from ADS encryption API to DBFCDXEX. For teams migrating from ADS.

| ADS | DBFCDXEX |
|---|---|
| `AdsSetPassword("pwd")` | `DbfcdxexSetup("pwd")` |
| `USE file VIA "ADS"` | `USE file VIA "DBFCDXEX"` |
| `AdsIsTableEncrypted()` | `CDXEX_IsTableEncrypted()` |
| `AdsEncryptTable()` | `CDXEX_EncryptTable()` |
| `AdsDecryptTable()` | `CDXEX_DecryptTable()` |

---

## sample06 - removed in v1.0

Demonstrated engine selection across `dummy`, `rot13`, `aes256`. The
proof-of-concept engines were removed; DBFCDXEX now exposes `aes256` only.

---

## sample07 - Wrong password detection (ADS-like)

**Build & run:** `go_msvc64 sample07`

1. Creates and encrypts `clientes.dbf`.
2. Opens with correct password → records clear.
3. Opens with wrong password → `EG_OPEN 2009 "Invalid password"` raised.

DBFCDXEX_OPEN decrypts the deletion flag of the first few records as a
probe; refuses to open if no valid flag is found.

---

## sample08 - All field types + size comparison plain vs encrypted

**Build & run:** `go_msvc64 sample08`

1. Creates `data/emp_plain.dbf` with all common types (C, N, D, L, M), 100 records.
2. Copies to `data/emp_enc.dbf` and encrypts in-place.
3. Verifies **encrypted size == plain size** (AES-CTR does not inflate storage).
4. Reads back record 50 for round-trip integrity check.

---

## sample09 - CDXEX_IsOurSign() smoke test

**Build & run:** `go_msvc64 sample09`

Distinguishes our encrypted tables from plain DBF and from tables that
have the ADS marker but not our salt. Covers 3 cases: plain, ours, ADS-like.

---

## sample10 - CDXEX_Check() smoke test

**Build & run:** `go_msvc64 sample10`

Covers level 1 (structural) and level 2 (crypto probe) over plain,
encrypted, truncated, and wrong-password scenarios.

---

## sample11 - COPY TO / SORT TO encrypted->encrypted regression

**Build & run:** `go_msvc64 sample11`

Regression for audit v4b t17/t21/t26. Verifies that COPY TO and SORT TO
between two encrypted tables do not double-encrypt via the DBTF_PUTREC
fast-path. Expected: `5 total | 5 passed | 0 failed`.

---

## sample12 - Defensive error regression (fase 4)

**Build & run:** `go_msvc64 sample12`

Each test case was previously silent (data corruption or clear-leak) and
is now expected to raise a Harbour error. Covers PACK on encrypted, COPY TO
plain destination, bad password detection, etc.
Expected: `7 total | 7 passed | 0 failed`.

---

## sample13 - Baseline benchmark: plain DBFCDX vs DBFCDXEX

**Build & run:** `go_msvc64 sample13`

Measures open, sequential read, 20k seeks, 50k updates for plain DBFCDX
and DBFCDXEX side-by-side. Use to track performance overhead per version.

---

## sample14 - End-to-end benchmark v1.0

**Build & run:** `go_msvc64 sample14` (default N=100 000)
Custom record count: build first, then `sample14.exe [N]`

Measures every public operation (open, read, seek, append, update, copy,
index) over a mixed-type table, reporting ms and MB/s. Table lives in
`data/bench_all.dbf`.

---

## sample15 - Multi-process concurrency battery (6 scenarios)

**Build & run:** `go_msvc64 sample15` (default K=1, stress: `sample15.exe main 100`)

| Scenario | Description |
|---|---|
| s1 | Shared reads (smoke) |
| s2 | Concurrent appends with RLOCK |
| s3 | RLOCK respect across processes |
| s4 | Password probe under concurrent write |
| s5 | Key-state convivence (good/bad/no password) |
| s6 | CDX under concurrent appends + reopen assert |

Expected: `3 + K*3 total | all passed | 0 failed`.
Verifies the 0x16 marker fix: s2/s6 were failing ~4% (native) / ~16%
(Wine) before the fix.

---

## sample16 - Append-in-clear regression (TBrowse context)

**Build & run:** `go_msvc64 sample16`

Regression test for the bug where `dbAppend()` wrote the new record in
clear (all `0x20`) when a TBrowse-style getValue loop had left the
lazy-decrypt cache hot (`fRecClear=TRUE`) just before the append.

Root cause: `SUPER_APPEND`'s internal `goCold` called `putRec` with
`fRecClear=TRUE` → encrypted the blank; then our hook encrypted again
with the same nonce → XOR stream cipher cancelled → plaintext on disk.

Fix: `hb_cdxexAppend` forces `fRecClear=FALSE` before `SUPER_APPEND`
so only the hook encrypts, once.

Three scenarios: SHARED (original bug), EXCLUSIVE (guard), and
`append + FIELDPUT + append` (regression for the naive first fix that
flushed the previous record in clear). Expected: `3 total | 3 passed | 0 failed`.

---

## sample17 - RDD-level coverage (full-coverage plan)

**Build & run:** `go_msvc64 sample17`

Regression battery for the RDD entries at the DBFCDXEX level that used
to delegate silently to the parent (DBFCDX) with ambiguous or unsafe
semantics on encrypted tables. Covers both defensive refusals and a
complete working `PACK` on encrypted data.

Scenarios:
- `FIELDGET_FILE` / `FIELDPUT_FILE` on an encrypted memo raise error
  BASE/2014 (memo file I/O would bypass the memo encryption hook).
- `Deleted()` right after `dbGoTo` (without any prior `FIELDGET`)
  returns the correct deletion flag, not a stale ciphertext byte
  from `pRecord[0]`. Verified via the `deleted` hook that calls
  `hb_cdxexEnsureDecrypted` before delegating.
- `ZAP` preserves the salt + marker in the header, so reopening with
  a wrong password still raises 2009 afterwards.
- `PACK` compacts an encrypted table: 20 records, 5 deleted, PACK,
  then `RecCount()==15`, every surviving record is readable with the
  original password, and the raw bytes on disk contain no literal
  `"Pack-NNN"` marker (confirms re-encrypt with a fresh salt + nonce).

Expected: `10 total | 10 passed | 0 failed`.

Companion error codes: 2014 (memo file I/O refused), 2015 (`getRec`
refused), 2016 (interrupted PACK, `.pack.lock` sidecar detected at
open).

---

## sample20 - WITH AUDIT real-world (three sinks)

**Build & run:** `go_msvc64 sample20`

Showcase of the one-line `USE ... PASSWORD "..." WITH AUDIT bBlock`
syntax (handled by `dbUseAreaEx`). A small `employees` table is run
through the same business operations in three successive scenes,
each wired to a different audit sink:

| Scene | Sink | Trigger | Where events land |
|---|---|---|---|
| 1 | DBF | `SALARY` only | encrypted `audit.dbf` (separate password) |
| 2 | FILE | none (all fields) | plaintext TSV `audit.log` |
| 3 | USER | all except `GETVALUE` | codeblock that prints an ALERT when `SALARY >= 100000` |

Illustrates the three-dimensional model (sink / table registration /
session user) and makes the sink the only part of the code that
changes between scenes. Leaves `sample20_data/` for inspection.

