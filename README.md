<h1 style="display: flex; align-items: center;">
  <img src="https://raw.githubusercontent.com/carles9000/carles9000.github.io/main/images/rdd.png" height="50" style="margin-right: 10px;">
  RDD DbfCdxEx
</h1>



**DBFCDXEX** is a drop-in Harbour RDD (Replaceable Database Driver) that extends
the standard **DBFCDX** driver with transparent, per-file AES-256 encryption of
records, memo blocks and CDX index pages. Applications that use
`USE ... VIA "DBFCDX"` can switch to `USE ... VIA "DBFCDXEX"` after calling
`CDXEx_Setup( cPassword )` once at startup — the data-access code itself is
unchanged.

---

## 🖥️ Built with Claude Code
I designed and implemented this RDD as an AI-assisted systems programming experiment
, using **[Claude Code](https://claude.ai/code)** Anthropic’s official command-line interface for Claude, as the primary development tool.

The complete RDD (C source code, Harbour API, pluggable engine framework, examples, and a suite of 111 regression tests (106 from Harbour itself plus 5 crypto-specific checks)) was developed in less than **24 hours** of hand-to-hand programming with Claude Code. The workflow was conversational, outlining the scenario and my roadmap: describe a requirement, review the generated C/PRG code, compile, run, observe the error, describe it again, and repeat. Claude Code handled the low-level internals of Harbour’s RDD (CDXAREA structures, page-level I/O points, header byte management), allowing me to focus on design decisions.

Experience shows that the code of complex and specialized systems - internal aspects of Harbour, integration with the Windows BCrypt API, encryption of CDX pages - is within reach of AI-assisted development when the user contributes their domain knowledge to guide the collaboration.

---



## 🔧 Basic code

```harbour
#include "dbfcdxex.ch"

REQUEST DBFCDXEX

PROCEDURE Main()

   RDDSetDefault( "DBFCDXEX" )
   
   CDXEx_Setup( "MyP@ssword123" ) // set with a general password
   
   USE customers SHARED NEW   // If the table is encrypted, it opens it.
   USE sales SHARED NEW       // If the table is not encrypted, it opens it.
   ...
   
   USE rols SHARED NEW PASSWORD "T#r4t@"  // Open with a diferent password   

RETURN
```


## 📖 Documentation

| Title | Description |
|-------|-------------|
| [manual.md](docs/manual.md) | Full reference: public API, USE extensions, audit engine, KDF options and sample walk-through. |
| [performance.md](docs/performance.md) | Plain DBFCDX vs DBFCDXEX benchmarks (open / read / seek / update / index) on Windows and Linux. |
| [robustness-and-corruption.md](docs/robustness-and-corruption.md) | Failure-mode analysis: interrupted PACK, truncated headers, wrong password, canary checks and recovery procedures. |


## 🔒 Security model & limitations

### What DBFCDXEX 2.0 protects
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


Treat DBFCDXEX as a lock, not a vault: strong enough to make casual data
exfiltration useless, not strong enough to hand the file to a motivated
attacker with a password cracker.

---

## 📒 Audit (2.0)

DBFCDXEX 2.0 adds an opt-in audit engine that emits an event for every
relevant RDD write and (opt-in) read: **OPEN**, **APPEND**, **PUTVALUE**,
**GETVALUE**, **DELETE**, **RECALL**, **ZAP**, **CLOSE**, **OPEN_DENIED**.
Events carry the table path, record number, command, field, old/new
values, user, machine and a free cargo item. Three sinks are available:
**USER** (codeblock), **FILE** (TSV) and **DBF** (encrypted-capable
table).


---

## 🧪 Samples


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
| `sample18` | `WITH AUDIT` real-world walkthrough: same employees table against the three sinks in succession |
| `sample19` | **2.2 hooks** — logging-only hooks on CDX page / sort / DBF / FPT I/O. Build with `go_msvc64_usr sample19` |
| `sample20` | **2.2 hooks** — toy stream-cipher on CDX page writes, companion to sample19 but transforming. Build with `go_msvc64_usr sample20` |
| `browse`   | Simple browse example on an encrypted table |
| `rddtest`  | rddtest from Harbour |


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

## 📝 [One day's story, skynet is coming...](https://httpd2.blogspot.com/2026/04/y-llego-el-dia-claude-code.html)


<h1 style="display: flex; align-items: center;">
  <img src="https://raw.githubusercontent.com/carles9000/carles9000.github.io/main/images/harbour.png" height="90" style="margin-right: 10px;">
  &copy; Harbour Project, 2026 
</h1>
