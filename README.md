<h1 style="display: flex; align-items: center;">
  <img src="https://raw.githubusercontent.com/carles9000/carles9000.github.io/main/images/rdd.png" height="50" style="margin-right: 10px;">
  RDD DbfCdxEx
</h1>



**DBFCDXEX** is a drop-in Harbour RDD (Replaceable Database Driver) that extends
the standard **DBFCDX** driver with transparent, per-file AES-256 encryption of
records, memo blocks and CDX index pages. Applications that use
`USE ... VIA "DBFCDX"` can switch to `USE ... VIA "DBFCDXEX"` after calling
`DbfcdxexSetup( cPassword )` once at startup — the data-access code itself is
unchanged.

See **Security model & limitations** below before shipping: the 1.0 release
uses a lightweight KDF, is **not MT-safe**, and does not authenticate records
(no HMAC per page). It protects data at rest against an attacker who only sees
the files; it is not a replacement for transport encryption or an HSM.

---

## 🖥️ Built with Claude Code
I designed and implemented this RDD as an AI-assisted systems programming experiment
, using **[Claude Code](https://claude.ai/code)** Anthropic’s official command-line interface for Claude, as the primary development tool.

The complete RDD (C source code, Harbour API, pluggable engine framework, examples, and a suite of 111 regression tests (106 from Harbour itself plus 5 crypto-specific checks)) was developed in less than **24 hours** of hand-to-hand programming with Claude Code. The workflow was conversational, outlining the scenario and my roadmap: describe a requirement, review the generated C/PRG code, compile, run, observe the error, describe it again, and repeat. Claude Code handled the low-level internals of Harbour’s RDD (CDXAREA structures, page-level I/O points, header byte management), allowing me to focus on design decisions.

Experience shows that the code of complex and specialized systems - internal aspects of Harbour, integration with the Windows BCrypt API, encryption of CDX pages - is within reach of AI-assisted development when the user contributes their domain knowledge to guide the collaboration.

---



## 🔧 Harbour API

```harbour
// Setup password (call before USE or dbCreate)
DbfcdxexSetup( "MyPassword" )

// Open / create encrypted table
USE myfile VIA "DBFCDXEX" SHARED
USE myfile VIA "DBFCDXEX" EXCLUSIVE NEW PASSWORD "MyPsw@123"

// Convert existing tables
CDXEX_EncryptTable()           // encrypt plain table in-place (EXCLUSIVE)
CDXEX_DecryptTable()           // decrypt back to plain DBF (EXCLUSIVE)

// Query / diagnostic
CDXEX_IsTableEncrypted()       // .T. / .F. — reads on-disk marker
CDXEX_IsOurSign()              // .T. if encrypted by DBFCDXEX (marker + salt)
CDXEX_Check( cFile, nLevel )   // integrity check: level 1=structural, 2=crypto probe
CDXEX_Info()                   // diagnostic string: engine, key state, record count
CDXEX_Version()                // DBFCDXEX library version string (e.g. "1.0")
```

| Error code | Meaning |
|---|---|
| 2008 | Password argument invalid (empty, non-string, or >255 bytes) |
| 2009 | Invalid password — canary stored in the DBF header did not decrypt to the expected value |
| 2010 | PACK: requires EXCLUSIVE + read/write on encrypted table |
| 2011 | COPY TO / APPEND FROM would leak plaintext |
| 2012 | SORT TO would leak plaintext |
| 2013 | Non-string memo value on encrypted table |
| 2014 | Memo file I/O (`FIELDGET_FILE` / `FIELDPUT_FILE`) not supported on encrypted table |
| 2015 | Raw record access (`getRec`) not supported on encrypted table |
| 2016 | Interrupted PACK detected (`.pack.lock` sidecar present) — restore backup |
| 2017 | Table is marked encrypted but no password is active (call `DbfcdxexSetup` first) |
| 2018 | Index file is not encrypted or is incompatible — delete the `.cdx` and REINDEX, or re-encrypt the table |

---

## 🔒 Security model & limitations

### What DBFCDXEX 1.0 protects
- **Confidentiality at rest.** Records, memo blocks and CDX pages are stored
  encrypted with AES-256-CTR. An attacker who only sees the `.dbf` / `.fpt` /
  `.cdx` files cannot recover field values, memo content or index keys.
- **Per-file salt.** Each table gets a random 10-byte salt in its DBF header, so
  the same password on two tables derives two different keys.
- **Open-time password check.** A 4-byte canary stored in the DBF header
  (encrypted with the derived key) is decrypted at open: wrong password →
  error 2009 without ever reading record data.
- **Marker + canary precheck before SUPER_OPEN.** If the table is marked
  encrypted but no password is active, open fails with error 2017. If the
  production `.cdx` is in clear (legacy index on an encrypted table) open
  fails with error 2018.

### What DBFCDXEX 1.0 does *not* do
- **Not multi-threaded.** `DbfcdxexSetup` stores the password in a process-wide
  static buffer. One password at a time per process; no per-area / per-thread
  keys yet.
- **No authentication / integrity tag per page.** CTR mode protects
  confidentiality, not integrity. A targeted flip of ciphertext bytes will
  decrypt to flipped plaintext bytes without detection at the record level.
- **Lightweight KDF.** Key derivation is a single HMAC-SHA256 pass over the
  password and per-file salt. This is effectively zero defense against an
  offline dictionary / brute-force attack on weak passwords. Format version
  byte `0x01` in the DBF header pins this KDF; byte `0x02` is reserved for a
  future PBKDF2/Argon2 migration.
- **Codepage caveat (password).** The password is stored as raw bytes. Two
  codepages that render the same visual password as different byte sequences
  will derive different keys. Keep passwords ASCII for portability.
- **Codepage caveat (table).** The DBF header has no portable codepage field,
  so DBFCDXEX cannot auto-detect or store the application's codepage. Declare
  it explicitly at open time (`USE t VIA "DBFCDXEX" CODEPAGE "ES850"`) and
  stay consistent across writers and readers. `ES850` / `ESWIN` give the
  expected Spanish ordering (`ñ` between `n` and `o`, accents sorted with
  their base letter). `UTF8` works too but sorts initial accented letters
  (`á`, `ñ`, …) after `z`, which is almost never what you want.
- **Metadata in clear.** Encryption covers record data, memo blocks and CDX
  pages. The DBF header itself is *not* encrypted: field structure (names,
  types, widths), record count, last-update date, and the per-file salt
  remain visible. Treat them as public.
- **Password hygiene.** Use a long, random password (≥ 20 chars, mixed
  classes). Because the KDF is a single HMAC pass, a weak password is a
  weak key -- regardless of how long AES-256 looks on paper.
- **Not ADS-compatible.** DBFCDXEX files share the marker bit with Advantage
  Database Server tables but use a different on-disk layout. `CDXEX_IsOurSign`
  distinguishes the two; see `sample09`.

Treat DBFCDXEX as a lock, not a vault: strong enough to make casual data
exfiltration useless, not strong enough to hand the file to a motivated
attacker with a password cracker.

---

## 🧪 Samples

All samples are in `samples/`. Each one is self-contained.
**Build & run:** `go sampleXX` (Windows, MSVC64), `go_mingw64 sampleXX` (Windows, mingw64) or `./go_gcc.sh sampleXX` (Linux/WSL). To pass arguments on Linux/WSL: `./go_gcc.sh sampleXX [args]`. On Windows, build with `go sampleXX` and then run the exe directly: `sampleXX [args]`.

| Sample | What it demonstrates |
|--------|----------------------|
| `sample01` | Encrypt a plain DBF table in-place with `CDXEX_EncryptTable()` |
| `sample02` | Transparent read, write, and DBSEEK on an encrypted table |
| `sample03` | Decrypt back to plain DBF with `CDXEX_DecryptTable()` |
| `sample04` | Diagnostics: `CDXEX_Info()` and `CDXEX_IsTableEncrypted()` |
| `sample05` | ADS (Advantage Database Server) API migration guide |
| `sample07` | Wrong-password detection: error 2009 raised at open (ADS-like) |
| `sample08` | All field types (C/N/D/L/M) + encrypted size == plain size |
| `sample09` | `CDXEX_IsOurSign()` — distinguish our tables from plain or ADS |
| `sample10` | `CDXEX_Check()` — structural and crypto integrity probe |
| `sample11` | COPY TO / SORT TO encrypted→encrypted regression (audit v4b) |
| `sample12` | Defensive error regression: PACK, COPY plain, bad password, etc. |
| `sample13` | Benchmark baseline: plain DBFCDX vs DBFCDXEX |
| `sample14` | End-to-end benchmark v1.0. Arg `[N]`, default 100 000 |
| `sample15` | Multi-process concurrency battery: 6 scenarios of concurrent appends, RLOCK, password probe and CDX integrity |
| `sample16` | Append-in-clear regression: `dbAppend()` writes encrypted even with hot lazy-decrypt cache (TBrowse context) |
| `sample17` | RDD-level coverage: memo file I/O rejection, `Deleted()` after `dbGoTo`, `ZAP`/`PACK` preserve salt+marker |
| `browse`   | Simple browse example on an encrypted table |
| `rddtest`  | Full regression suite: 111 tests (106 cdxcl52 + 5 crypto-regression checks), 0 errors |

### 🔔 rddtest in detail

**rddtest** adapts Harbour's `cdxcl52.prg` test suite (by Przemysław Czerpak) to run against DBFCDXEX. Covers navigation, index operations, SEEK (exact/soft-seek/last duplicate), DELETE/RECALL, and a dedicated encryption-verification section that reopens the table as plain DBFCDX, confirms raw record bytes differ from the decrypted values, scans the `.cdx` for leaked tag names / key expressions, builds a side table with recognisable keys (`SecretName…`) and asserts they never appear in the raw `.cdx`, and checks that opening without password raises 2017 and that the wrong password raises 2009 both on populated and on empty tables.

**Result: 111 tests, 0 errors.**

---

## ⚙️ Building

Requirements:

- [Harbour](https://harbour.github.io/) (`c:\harbour`)


   - MSVC64 (Windows)
   - MINGW64 (Windows)
   - GCC (Linux)

---

## 💬 *"Yesterday, we were building worlds; today, we’re just supervising their creation."*

What started as a simple experiment to see where AI is at has ended up blurring my entire identity as a coder. Honestly, it’s a trip—seeing the lifework of legends like Bruno Cantero, Horacio Roldan, and Przemysław swallowed up and outdone by a system in just a few hours. It gives you this inevitable sense of vertigo.

 We aren't writing the script anymore; we’re just proofreading it. We’ve become "fact-checkers" for someone else's miracles. As we shift from being hands-on craftsmen to just captains of the machine, the question sticks with you: if the execution isn’t ours anymore, what’s left of our authorship? The change isn't "coming", it's already changed who we are.

## 📝 [One day's story...](https://httpd2.blogspot.com/2026/04/y-llego-el-dia-claude-code.html)


<h1 style="display: flex; align-items: center;">
  <img src="https://raw.githubusercontent.com/carles9000/carles9000.github.io/main/images/harbour.png" height="90" style="margin-right: 10px;">
  Harbour Project, 2026 
</h1>
