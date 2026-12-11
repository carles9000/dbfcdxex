<h1 style="display: flex; align-items: center;">
  <img src="https://raw.githubusercontent.com/carles9000/carles9000.github.io/main/images/rdd.png" height="50" style="margin-right: 10px;">
  RDD DbfCdxEx
</h1>



**DBFCDXEX** is a drop-in Harbour RDD (Replaceable Database Driver) that extends
the standard **DBFCDX** driver with transparent, per-file AES-256 encryption.
Any existing application that uses `USE ... VIA "DBFCDX"` can switch to
`USE ... VIA "DBFCDXEX"` and get full encryption with zero changes to the
data-access code.

---

## 🖥️ Built with Claude Code
I designed and implemented this RDD as an AI-assisted systems programming experiment
, using **[Claude Code](https://claude.ai/code)** Anthropic’s official command-line interface for Claude, as the primary development tool.

The complete RDD (C source code, Harbour API, pluggable engine framework, examples, and a suite of 106 regression tests from Harbour itself) was developed in less than **24 hours** of hand-to-hand programming with Claude Code. The workflow was conversational, outlining the scenario and my roadmap: describe a requirement, review the generated C/PRG code, compile, run, observe the error, describe it again, and repeat. Claude Code handled the low-level internals of Harbour’s RDD (CDXAREA structures, page-level I/O points, header byte management), allowing me to focus on design decisions.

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
```

| Error code | Meaning |
|---|---|
| 2009 | Invalid password (deletion-flag probe failed at open) |
| 2010 | PACK: requires EXCLUSIVE + read/write on encrypted table |
| 2011 | COPY TO / APPEND FROM would leak plaintext |
| 2012 | SORT TO would leak plaintext |
| 2013 | Non-string memo value on encrypted table |
| 2014 | Memo file I/O (`FIELDGET_FILE` / `FIELDPUT_FILE`) not supported on encrypted table |
| 2015 | Raw record access (`getRec`) not supported on encrypted table |
| 2016 | Interrupted PACK detected (`.pack.lock` sidecar present) — restore backup |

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
| `sample15` | Multi-process concurrency battery. 6 scenarios exercising concurrent appends, RLOCK, password probe under write, and CDX integrity under concurrent index writes. Stress-tested at **K=100** (303 checks) on both MSVC64 and Wine with 0 failures. Validates the 2026-12-09 marker fix (pre-fix failure rate: ~4% native, ~16% Wine).|
| `sample16` | Append-in-clear regression (TBrowse context). Verifies that `dbAppend()` writes encrypted even when the lazy-decrypt cache is hot (`fRecClear=TRUE`) from prior `getValue` calls. 3 scenarios: SHARED + EXCLUSIVE + append+FIELDPUT+append. Expected: `3 total | 3 passed | 0 failed`. |
| `sample17` | RDD-level coverage (full-coverage plan). `FIELDGET_FILE`/`FIELDPUT_FILE` on encrypted memo raise 2014; `Deleted()` is correct after a fresh `dbGoTo` without a prior `FIELDGET`; `ZAP` preserves salt+marker (wrong password still rejected afterwards); `PACK` compacts, keeps data readable and re-encrypts with a fresh salt. Expected: `10 total | 10 passed | 0 failed`. |
| `browse`   | Interactive full-screen TBrowse on an encrypted table (C/N/D/L). In-cell edit (Enter), insert (F6), delete/recall (F7), record lock/unlock (F8), filter (F9). Info panel: record counter, deleted flag, lock state + locks held, key legend |
| `rddtest`  | Full regression suite: 106 tests, 0 errors |

### 🔔 rddtest in detail

**rddtest** adapts Harbour's `cdxcl52.prg` test suite (by Przemysław Czerpak) to run against DBFCDXEX. Covers navigation, index operations, SEEK (exact/soft-seek/last duplicate), DELETE/RECALL, and a dedicated encryption-verification section that reopens the table as plain DBFCDX and confirms the raw bytes differ from the decrypted values.

**Result: 106 tests, 0 errors.**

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
