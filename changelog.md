# Changelog

All notable changes to DBFCDXEX are documented in this file.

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
  `DbfcdxexSetup` and `DbfcdxexSetPendingPass`. Previously it was
  silently truncated, so two different passwords could unlock the same
  table.

### Known limitations (deferred to later releases)
- Not multi-thread safe: `DbfcdxexSetup` stores the password in a
  process-wide static buffer.
- No per-page integrity tag. AES-CTR gives confidentiality, not
  authentication; targeted ciphertext flips decrypt to flipped
  plaintext bytes without detection.
- Lightweight KDF (single HMAC-SHA256). Future `0x02` format will switch
  to PBKDF2/Argon2 and provide a migration path.
