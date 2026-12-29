# DBFCDXEX - Manual

Verified against DBFCDXEX 2.2 (`CDXEX_Version() == "2.2"`). Includes
the `flush_every` throughput opt-in and the inline `OLD`/`NEW`/`CARGO`
(`C254`) + memo overflow (`EXTRA`) layout of the audit DBF. 2.2 adds
the public **Hook API** over the shared DBFCDX I/O surface — see the
dedicated chapter at the end of this manual. Acceptance suite:
`tests/test_audit.prg`, 122/122.

## Table of contents

- [Basic usage](#basic-usage)
- [Error codes](#error-codes)
- [Passwords](#passwords) — one global, per-table, create, errors
- [Audit in four lines](#audit-in-four-lines) — one field, read triggers, on/off
- [Function reference](#function-reference)
- [Mental model](#mental-model)
- [Recommended application startup](#recommended-application-startup)
- [Sinks: DBF, FILE and USER](#sinks-dbf-file-and-user)
  - [DBF: the standard sink](#dbf-the-standard-sink)
  - [Period rotation](#period-rotation)
  - [KDF: PBKDF2 opt-in](#kdf-pbkdf2-opt-in)
  - [Durability: `fsync` opt-in](#durability-fsync-opt-in)
  - [FILE: TSV text](#file-tsv-text)
  - [USER: custom sink](#user-custom-sink)
- [Registering tables: use cases](#registering-tables-use-cases) — 8 patterns
- [User and cargo](#user-and-cargo)
- [The event](#the-event) — keys and commands
- [The audit table](#the-audit-table) — schema and typical queries
- [Codeblock rules](#codeblock-rules)
- [Sink failures](#sink-failures)
- [Security and known limits](#security-and-known-limits)
- [Complete recipe, start to finish](#complete-recipe-start-to-finish)
- [Hook API (2.2)](#hook-api-22) — observe or transform I/O without owning the RDD

## At a glance

The ten calls that cover 90% of usage:

| Call                                                | Purpose                            |
|-----------------------------------------------------|------------------------------------|
| `CDXEx_Setup( cPwd )`                             | Global password for the process    |
| `CDXEx_Setup( cPwd, { "kdf" => "PBKDF2", "iterations" => N } )` | Opt-in PBKDF2 KDF (fmt 0x02) |
| `USE t VIA "DBFCDXEX" PASSWORD cPwd`                | Open with per-table password       |
| `CDXEx_InitAudit( "DBF", cPath )`                   | Start DBF sink                     |
| `CDXEx_InitAudit( "DBF", cPath, { "fsync" => .T. } )` | DBF sink with hard commit        |
| `CDXEx_InitAudit( "FILE", cPath )`                  | Start TSV sink                     |
| `CDXEx_InitAudit( "USER", bBlock )`                 | Start user-defined sink            |
| `CDXEx_Audit( cTable, bBlock )`                     | Register trigger for a table       |
| `CDXEx_Audit( cTable, NIL )`                        | Unregister trigger                 |
| `CDXEx_InitAudit( .F. )`                            | Stop auditing (triggers kept)      |

## Basic usage

DBFCDXEX works like DBFCDX. Change the RDD and, if the table is
encrypted, set the password before opening it.

```harbour
#include "dbfcdxex.ch"

REQUEST DBFCDXEX

PROCEDURE Main()

   RDDSetDefault( "DBFCDXEX" )

   // Plain table, no encryption
   USE clients SHARED NEW

   // Encrypted table using the global password
   CDXEx_Setup( "MyLongAndSecurePassword" )
   USE salaries SHARED NEW

RETURN
```

## Error codes

| Code | Meaning |
|------|---------|
| 2008 | Password argument invalid (empty, non-string, or >255 bytes) |
| 2009 | Invalid password — canary stored in the DBF header did not decrypt to the expected value |
| 2010 | PACK: requires EXCLUSIVE + read/write on encrypted table |
| 2011 | COPY TO / APPEND FROM would leak plaintext |
| 2012 | SORT TO would leak plaintext |
| 2013 | Non-string memo value on encrypted table |
| 2014 | Memo file I/O (`FIELDGET_FILE` / `FIELDPUT_FILE`) not supported on encrypted table |
| 2015 | Raw record access (`getRec`) not supported on encrypted table |
| 2016 | Interrupted PACK detected (`.pack.lock` sidecar present) — restore backup |
| 2017 | Table is marked encrypted but no password is active (call `CDXEx_Setup` first) |
| 2018 | Index file is not encrypted or is incompatible — delete the `.cdx` and REINDEX, or re-encrypt the table |
| 2031 | Audit schema mismatch — existing `audit.dbf` has wrong column layout |

## Passwords

### One password for the whole application

```harbour
CDXEx_Setup( "MyLongAndSecurePassword" )
USE salaries SHARED NEW
USE payroll  SHARED NEW
```

The global password stays active for all subsequent opens and creates.

### A different password for one table

```harbour
USE salaries VIA "DBFCDXEX" SHARED NEW PASSWORD "SalariesPassword"
```

The `PASSWORD` clause applies only to that single open.

### Creating an encrypted table

```harbour
CDXEx_Setup( "MyLongAndSecurePassword" )

dbCreate( "salaries", { ;
   { "ID",     "N",  6, 0 }, ;
   { "NAME",   "C", 40, 0 }, ;
   { "SALARY", "N", 12, 2 } } )
```

If no password is active, the table is created unencrypted.

### Typical errors

- Encrypted table, no active password: error **2017**.
- Wrong password: error **2009**.
- Empty password or longer than 255 bytes: error **2008**.

Use a long, random password. The current key derivation is lightweight:
a short password can be brute-forced if someone walks away with the
files.

## Audit in four lines

```harbour
// 1. Where to send audit events: default is audit.dbf
CDXEx_InitAudit()

// 2. Who is using the application
CDXEx_AuditUser( "maria" )

// 3. Which table to audit: no codeblock = everything
CDXEx_Audit( "config.dbf" )

// 4. Open and work as usual
USE config SHARED NEW
```

Or define the audit directly in the USE statement:

```harbour
USE config VIA "DBFCDXEX" SHARED NEW WITH AUDIT
```

### Audit only one field

```harbour
CDXEx_Audit( "sales.dbf", {| h | h[ "field" ] == "AMOUNT" } )
USE sales SHARED NEW
```

Changes to `AMOUNT` are recorded. In addition, structural operations on
any registered table are always recorded: `CREATE`, `OPEN`,
`OPEN_DENIED`, `CLOSE`, `APPEND`, `DELETE`, `RECALL`, `ZAP` and `PACK`.

### Audit who reads a high salary

```harbour
CDXEx_Audit( "salaries.dbf", ;
   {| h | h[ "cmd" ] == "GETVALUE" .AND. ;
          h[ "field" ] == "SALARY" .AND. ;
          h[ "value" ] > 100000 }, .T. )   // .T. = enable read auditing
```

Without the final `.T.` no reads are audited at all. This is deliberate:
reads are the most frequent operation and auditing them by default would
multiply volume.

### Turn off and back on

```harbour
CDXEx_InitAudit( .F. )   // stop; registered triggers are kept
CDXEx_InitAudit()        // resume without re-registering
```

## Function reference

| Function | What it does |
|----------|-------------|
| `CDXEx_Setup( cPassword )` | Sets the global password for opening/creating encrypted tables. |
| `CDXEx_Setup( cPassword, hOpts )` | Same, with KDF opt-in: `{ "kdf" => "PBKDF2", "iterations" => N }`. |
| `CDXEx_Setup()` | Clears the active global password and KDF opt-in. |
| `USE table ... PASSWORD cPassword` | Opens a table with a one-off password for that open only. |
| `CDXEX_EncryptTable()` | Encrypts the currently open (EXCLUSIVE) table in place. |
| `CDXEX_DecryptTable()` | Decrypts the currently open (EXCLUSIVE) table in place. |
| `CDXEX_IsTableEncrypted( [cFile] )` | Returns `.T.` if the open table, or the given file, carries the encrypted marker (reads disk header). |
| `CDXEX_IsOurSign( [cFile] )` | Returns `.T.` if the table was encrypted by DBFCDXEX (marker + salt, reads disk header). |
| `CDXEx_IsEncrypted( [cAlias] )` | Returns `.T.` if the active work area (or the given alias) is currently open and encrypted; queries the in-memory state, no disk read. |
| `CDXEX_Check( cFile [, nLevel] [, cPassword] )` | Structural or crypto integrity check; returns a result hash. |
| `CDXEX_Info()` | Returns a diagnostic string: engine, key state, record count, version. |
| `CDXEX_Version()` | Returns the library version string (e.g. `"2.2"`). |
| `CDXEx_InitAudit()` | Enables auditing to `audit.dbf` (default sink). |
| `CDXEx_InitAudit( .T. )` | Same as no arguments. |
| `CDXEx_InitAudit( .F. )` | Disables auditing; registered triggers are kept. |
| `CDXEx_InitAudit( "DBF", cPath [, xPassOrHash] )` | Audit to a DBF table, optionally encrypted, rotated or `fsync`-ed. |
| `CDXEx_InitAudit( "FILE", cPath [, hOpts] )` | Audit to a TSV text file, one line per event. |
| `CDXEx_InitAudit( "USER", bBlock )` | Delivers each event to an application codeblock. |
| `CDXEx_Audit( cTable )` | Audits all changes on all fields of the table. |
| `CDXEx_Audit( cTable, bTrigger [, lRead] )` | Audits the changes that the trigger codeblock allows through. |
| `CDXEx_Audit( cTable, NIL )` | Removes all triggers for that table. |
| `USE table ... WITH AUDIT [bTrigger]` | Registers the audit trigger at USE time. |
| `CDXEx_AuditUser( cUser [, xCargo] )` | Sets the session user and cargo stamped on every event. |
| `CDXEx_AuditUser( bBlock )` | Gets user/cargo by evaluating a codeblock on each event. |
| `CDXEx_AuditUser( NIL )` | Clears session user and cargo (e.g. on logout). |
| `CDXEx_AuditBroken()` | Returns `.T.` if an audit codeblock failed and the engine is halted. |
| `CDXEx_AuditReadRow()` | Reads OLD/NEW/CARGO from the current audit row, resolves `_O:` overflow and deserializes the typed prefix back to a native Harbour value. |

---

## Mental model

Auditing answers three questions: **who, when and what**.

There are three independent pieces:

1. **Sink**: where events go. Set once with `CDXEx_InitAudit()`: a DBF
   table, a text file, or your own codeblock.
2. **Table registration**: which tables are audited and under what
   conditions. Set with `CDXEx_Audit()` or `WITH AUDIT` in the `USE`.
3. **Session user**: who is using the application. Set with
   `CDXEx_AuditUser()` after login.

Initialising the audit engine does not audit any table on its own. A
table without a registration generates no events even if the engine is
active.

One audit table holds all events from all audited tables. Each row
carries the `TABLE` field with the source table's path, so you can ask
both "who touched salaries this week" and "what did Maria do yesterday"
from a single file.

## Recommended application startup

```harbour
#include "dbfcdxex.ch"

REQUEST DBFCDXEX

PROCEDURE Main()

   RDDSetDefault( "DBFCDXEX" )

   // Global password for encrypted tables
   CDXEx_Setup( GetAppPassword() )

   // Audit: dedicated table, encrypted, monthly rotation
   CDXEx_InitAudit( "DBF", "data\audit.dbf", ;
      { "password" => GetAuditPassword(), "rotate" => "MONTH" } )

   // User after login
   CDXEx_AuditUser( cCurrentUser, cTerminal )

   // Registered tables
   CDXEx_Audit( "config.dbf" )
   CDXEx_Audit( "sales.dbf", {| h | h[ "field" ] == "AMOUNT" } )
   CDXEx_Audit( "salaries.dbf", ;
      {| h | h[ "cmd" ] == "GETVALUE" .AND. ;
             h[ "field" ] == "SALARY" .AND. ;
             h[ "value" ] > 100000 }, .T. )

   // From here on, the application works as usual
   USE config   SHARED NEW
   USE sales    SHARED NEW
   USE salaries SHARED NEW

RETURN
```

The audit table opens at `CDXEx_InitAudit()` time in shared mode and
stays open until the audit is disabled or the program exits. Each
user/process holds its own handle on the same table; each row is written
with an append lock, `RLock` on the new record, flush and unlock. The
application never needs to open or close it.

## Sinks: DBF, FILE and USER

### DBF: the standard sink

```harbour
CDXEx_InitAudit()                              // audit.dbf in cwd
CDXEx_InitAudit( "DBF", "data\audit.dbf" )
CDXEx_InitAudit( "DBF", "data\audit.dbf", cAuditPassword )
CDXEx_InitAudit( "DBF", "data\audit.dbf", ;
   { "password" => cAuditPassword, "rotate" => "MONTH" } )
```

Recommended: queryable with standard DBF tools and optionally encrypted
with DBFCDXEX.

Password precedence: **explicit `hOpts["password"]`** > global
`CDXEx_Setup` password > plaintext.

**Important:** the audit table stores real, unmasked values. It is as
sensitive as the most sensitive table it audits. If you audit salaries,
anyone who can open `audit.dbf` sees the salary figures even if
`salaries.dbf` is encrypted. Encrypt the audit table and restrict who
can open it.

### Period rotation

A single audit table grows forever: 1,000 changes a day is 365,000 rows
a year. Rotation splits the physical destination by period without
changing the logical model:

```harbour
CDXEx_InitAudit( "DBF", "audit.dbf", { "rotate" => "MONTH" } )
// Writes to audit_202612.dbf, audit_202701.dbf, ...

CDXEx_InitAudit( "DBF", "audit.dbf", { "rotate" => "YEAR" } )
// Writes to audit_2026.dbf, audit_2027.dbf, ...
```

Closed periods are never touched again: archive, compress or delete them
according to your retention policy, with no `PACK` and no locking.

### KDF: PBKDF2 opt-in

The default key derivation is a single `HMAC-SHA256(password, salt)`
pass (format `0x01`). Fast, but weak against offline brute force once an
attacker has the `.dbf` file. For higher-cost derivation at open time,
opt in to PBKDF2 (format `0x02`):

```harbour
CDXEx_Setup( GetAppPassword(), ;
   { "kdf" => "PBKDF2", "iterations" => 200000 } )
```

- **Scope.** The opt-in is global and sticky, exactly like the general
  password itself. Every `USE`/`dbCreate` performed after this call
  derives its key via PBKDF2 using the current iteration count.
- **Iterations.** Rounded down to multiples of 1024, clamped to the
  range [1024, 67 107 840]. Stored in the DBF header (bytes 0x14..0x15,
  uint16 LE, in KiB units) so each file carries its own cost.
- **Salt.** Still CSPRNG, 8 bytes at 0x0C..0x13. 64 bits of per-file
  entropy is NIST-OK for PBKDF2.
- **Readers.** The format byte at 0x17 drives dispatch. A fmt `0x02`
  file opens correctly even if the process did not opt in, as long as
  `CDXEx_Setup` (or `USE ... PASSWORD`) supplies the right password.
  Conversely, legacy `0x01` files keep opening with the HMAC path
  regardless of the opt-in — the opt-in only affects `dbCreate` and
  `CDXEX_EncryptTable`.
- **Trade-off.** 100 000 iterations on a modern x64 is a few ms per
  open; 200 000 is tens of ms. Audit sinks and short-lived scripts that
  open hundreds of tables will feel the cost. Long-running desktop apps
  that open each table once per session will not.
- **When to use.** Threat model includes offline attackers with the
  `.dbf` in hand (lost laptops, filtered backups). If your model is
  "intrusion protection only" (table never leaves the server), the
  default `0x01` KDF is already enough.

The audit sink's own `"password"` option is independent: it configures
the sink's DBF, not the general password. If you want the audit `.dbf`
itself derived with PBKDF2, set the opt-in before calling
`CDXEx_InitAudit`.

### Durability: `fsync` opt-in

By default the DBF sink writes each event with `GOCOLD` + `FLUSH`,
which drains Harbour's own buffers but leaves the write in the OS
cache. On a `kill -9` or power loss the last few events can be lost.

Pass `{ "fsync" => .T. }` to force a `hb_fileCommit` (Windows:
`FlushFileBuffers`, POSIX: `fsync`) after every audit row:

```harbour
CDXEx_InitAudit( "DBF", "data\audit.dbf", ;
   { "password" => cAuditPassword, "fsync" => .T. } )
```

Trade-off: one extra sync per event. On an HDD this is tens of
milliseconds; on SSD/NVMe it is sub-millisecond but still real.
Leave it off unless the audit is legally or regulatorily
required to survive an OS crash (banking, pharma, chain of
custody). The FILE sink already fsyncs every line unconditionally.

### Throughput: `flush_every` opt-in

By default the DBF sink calls `SELF_FLUSH` (plus `hb_fileCommit` when
`fsync` is also on) once per event. On bulk workloads this is the
dominant cost: the profiler shows ~1.7 ms/event just in the flush
phase on Windows. Pass `{ "flush_every" => N }` to amortize the flush
across N events:

```harbour
CDXEx_InitAudit( "DBF", "data\audit.dbf", ;
   { "password" => cAuditPassword, "flush_every" => 100 } )
```

- `N = 1` (default) preserves the historical per-event flush contract.
- `N >= 2` groups the flush: every N-th event triggers one flush that
  drains the previous batch. `N` must be a positive integer; non-numeric
  values and `N < 1` raise `EG_ARG`.
- The option is DBF-only. Setting it on the FILE sink raises `EG_ARG`:
  the FILE sink fsyncs every line unconditionally.
- Measured on `tests/test_bench_audit_flush` (10,000 scalar `PUTVALUE` events, Windows
  AES-256): with the Fase 2 inline schema, `flush_every => 100` drops
  elapsed from ~12 s (default per-event flush) to **1.55 s**, 143
  µs/evt. 8.3× faster than the per-event flush default.

**Concession.** With `N > 1` a `kill -9` or power cut can lose up to
`N - 1` already-emitted events: they were serialized and `SELF_PUTVALUE`-d
but the flush that would have made them durable had not fired yet. If
your audit must survive OS crashes, leave `N` at `1` (or combine with
`fsync => .T.`, which still fsyncs every N-th flush). The clean-shutdown
path (`CDXEx_InitAudit( .F. )`, `CDXEx_InitAudit( other_sink )` or
process exit via the sink destructor) flushes any pending batch.

### Audit DBF schema: inline C254 + overflow memo

The audit `.dbf` has 12 columns. `OLD`, `NEW` and `CARGO` are **inline
`C254`** (not memo). A trailing column `EXTRA M` carries values that
do not fit in 254 bytes:

| Column    | Type | Width | Notes                                     |
|-----------|------|-------|-------------------------------------------|
| SEQ       | +    | 4     | AUTOINC                                   |
| TIMESTAMP | @    | 8     |                                           |
| TABLE     | C    | 254   | absolute path                             |
| RECNO     | N    | 10    |                                           |
| CMD       | C    | 12    |                                           |
| FIELD     | C    | 64    |                                           |
| OLD       | C    | 254   | serialized (`N:`/`C:`/`M:`/...) or marker |
| NEW       | C    | 254   | serialized or marker                      |
| ID_USER   | C    | 64    |                                           |
| MACHINE   | C    | 64    |                                           |
| CARGO     | C    | 254   | serialized or marker                      |
| EXTRA     | M    | 10    | `FIELD\t<N>\t<Nbytes>` entries, concatenated |

**Overflow encoding.** When the serialized form of OLD / NEW / CARGO
exceeds 254 bytes — or when it would end in a trailing space, which
the C254 column cannot distinguish from its own pad — the sink writes
a short marker `"_O:OLD"` / `"_O:NEW"` / `"_O:CARGO"` in the C254
column and appends the payload to a per-event buffer as
`FIELD\t<N>\t<Nbytes>`, where `<N>` is the decimal byte length of the
payload and `<Nbytes>` is the serialized value verbatim. Multiple
overflows in the same event concatenate without a separator — the
length prefix drives the walker, so any byte (TAB, LF, NUL, trailing
spaces, binary) survives round-trip. A single `SELF_PUTVALUE` on
`EXTRA` flushes that buffer only when non-empty, so events where
every value fits inline avoid the memo write entirely.

**Reader convention.** A C254 value starting with `"_O:"` means "look
up `EXTRA`": scan length-prefixed entries sequentially (field name up
to `\t`, decimal byte count up to `\t`, then exactly that many bytes
of payload) until the marker matches; then deserialize the payload
with the usual typed-prefix rule. A declared length that overshoots
the buffer, or a marker with no matching entry, is an error — never
a silent truncation.

**Schema validation.** The sink validates column name + type + width
at `CDXEx_InitAudit` and raises `2031 EG_ARG "audit schema mismatch"`
on any divergence. There is no auto-migration from the earlier memo
layout: delete the stale `audit.dbf` or point the sink at a fresh path.

**No `empty_memo_skip` opt-in.** With `OLD`/`NEW`/`CARGO` as `C254`
columns the memo write cost that the opt-in targeted does not exist
in the default path. Equivalent savings are applied unconditionally
by the inline schema; the key is rejected as unknown.

### FILE: TSV text

```harbour
CDXEx_InitAudit( "FILE", "logs\audit.log" )
```

One line per event, fields separated by tab, control characters escaped
(`\t`, `\n`, `\r`, `\\`). Useful for feeding external tools.

**Warning:** the file is plaintext. If you audit sensitive values, that
`.log` contains those values.

### USER: custom sink

```harbour
CDXEx_InitAudit( "USER", {| hEvent | MyAuditSink( hEvent ) } )
```

The codeblock receives the full event hash and decides where to store it:
SQL, a server, a queue, another format. Protecting that data is the
application's responsibility.

### Switching sinks and turning off

```harbour
CDXEx_InitAudit( "FILE", "logs\audit.log" )  // replaces the previous sink
CDXEx_InitAudit( .F. )                       // stop; triggers kept
CDXEx_InitAudit()                            // resume without re-registering
```

An unknown mode or an empty path raises an error immediately. In
auditing, a typo cannot silently mean "not auditing".

## Registering tables: use cases

### Case 1: configuration table, all fields

No codeblock audits every change to every field. Typical for a
configuration table where you do not want to enumerate fields.

```harbour
CDXEx_Audit( "config.dbf" )
```

Only real changes are recorded. If a form saves the whole record and
only two of fifty fields actually changed, two `PUTVALUE` rows are
written, not fifty. Writing the same value generates no row.

### Case 2: a single field

```harbour
CDXEx_Audit( "sales.dbf", {| h | h[ "field" ] == "AMOUNT" } )
```

The trigger filters the detail by field: `PUTVALUE` and, if enabled,
`GETVALUE`. Structural operations on a registered table are always
audited: `CREATE`, `OPEN`, `OPEN_DENIED`, `CLOSE`, `APPEND`, `DELETE`,
`RECALL`, `ZAP` and `PACK`. So auditing the amount does not leave a
deletion untracked.

### Case 3: multiple conditions, multiple calls

Each call adds a trigger. Between triggers the combination is **OR**;
inside a trigger the logic is whatever you write, usually **AND**.

```harbour
CDXEx_Audit( "sales.dbf", {| h | h[ "field" ] == "AMOUNT" } )
CDXEx_Audit( "sales.dbf", {| h | h[ "field" ] == "DISCOUNT" .AND. ;
                                 h[ "new" ] > 20 } )
CDXEx_Audit( "sales.dbf", {| h | h[ "user" ] == "maria" .AND. ;
                                 h[ "cmd" ] == "PUTVALUE" } )
```

If two triggers fire on the same event, only one row is written.

### Case 4: a single user

```harbour
CDXEx_Audit( "customers.dbf", {| h | h[ "user" ] == "maria" } )
```

Useful for temporarily tracking a specific user without auditing
everyone.

### Case 5: who reads sensitive data

Reads are off by default. Enable them per table with the third parameter
`.T.`; the trigger decides which ones are recorded:

```harbour
// Who looks up the director's salary
CDXEx_Audit( "salaries.dbf", ;
   {| h | h[ "cmd" ] == "GETVALUE" .AND. ;
          h[ "field" ] == "SALARY" .AND. ;
          h[ "value" ] > 100000 }, .T. )
```

Writing a trigger that mentions `GETVALUE` is not enough: without `.T.`
read events are never generated. Auditing reads is expensive because
reading is the most frequent operation; enable it only on sensitive
tables with narrow conditions.

Registering with no codeblock and `.T.` audits all reads from the table
— an exceptional and costly option:

```harbour
CDXEx_Audit( "salaries.dbf", NIL, .T. )  // everything, including reads
```

### Case 6: define the trigger at open time

Triggers can be defined at startup, just before the `USE`, or while the
table is already open. They can also be set in the `USE` itself:

```harbour
USE sales VIA "DBFCDXEX" SHARED NEW WITH AUDIT ;
   {| h | h[ "field" ] == "AMOUNT" }
```

A registration via `CDXEx_Audit()` is persistent in the process and
applies to any open of that table, from whatever module. For sensitive
tables this is the safe path: nobody can forget it when opening from
another place.

Registering or removing a trigger also refreshes already-open areas in
the process, so you do not need to close and reopen a table for the new
policy to take effect on the next operation.

### Case 7: same name in different folders

Registering by name alone matches that table in any folder:

```harbour
CDXEx_Audit( "sales.dbf" )   // any sales.dbf
```

Registering with a path matches only that specific path:

```harbour
CDXEx_Audit( "data\2026\sales.dbf" )
CDXEx_Audit( "data\2025\sales.dbf", {| h | h[ "field" ] == "AMOUNT" } )
```

The `TABLE` field in the audit row stores the full path, so you can
distinguish whether the change was in 2026 or 2025 sales. This is the
typical multi-company or multi-year setup where each company or year has
its own folder. A path-based trigger with a separator is matched by
absolute path: a differently-rooted table with the same suffix does not
collide.

### Case 8: remove the audit for a table

```harbour
CDXEx_Audit( "sales.dbf", NIL )   // removes all its triggers
```

## User and cargo

The library does not know who logged in. The application says so once
per session and the audit stamps it on every event.

```harbour
// On login
CDXEx_AuditUser( "maria" )
CDXEx_AuditUser( "maria", "terminal-3" )   // session cargo

// On logout
CDXEx_AuditUser( NIL )
```

`CDXEx_AuditUser()` returns the previous user, so you can restore it
after a temporary impersonation, e.g. an administrator acting as another
user.

If the user can change without restarting, pass a codeblock that is
evaluated on each event:

```harbour
CDXEx_AuditUser( {|| AppCurrentUser() } )

CDXEx_AuditUser( {|| { "user"  => AppCurrentUser(), ;
                       "cargo" => AppTerminal() + "," + AppIP() } } )
```

If the application does not set a user, `ID_USER` is left empty; the
library never invents a user. `MACHINE` is filled automatically with the
machine name when the OS provides it.

### Cargo: the catch-all field

`cargo` has two levels:

1. **Session cargo**: the second parameter of `CDXEx_AuditUser()` or the
   `cargo` key in the dynamic hash. Terminal, IP, company, fiscal year.
   Stamped on every event, including structural operations.
2. **Event cargo**: assigned as `h[ "cargo" ]` inside a trigger. The
   business key of the record, the reason for the change. Applies only
   to `PUTVALUE`/`GETVALUE` because structural operations do not go
   through the trigger.

```harbour
// Store the business key alongside the change
CDXEx_Audit( "sales.dbf", {| h | h[ "cargo" ] := ;
                                 "invoice=" + hb_NToS( SALES->INVOICE ), ;
                                 h[ "field" ] == "AMOUNT" } )
```

This matters because `RECNO` is the record number at the time of the
event: after a `PACK` that number may point to a different record. DBF
tables typically have no primary key like MySQL; whoever needs a business
key puts it in `cargo`.

In the DBF/FILE sink `cargo` is serialized with the same type-prefixed
scheme used for `old`/`new`: a string lands as `C:<raw>`, a number as
`N:<value>`, a logical as `L:T`/`L:F`, a date as `D:YYYYMMDD`, a
timestamp as `T:YYYYMMDDHHMMSSFFF`, NIL as `N:` (empty), and any
array/hash/object as the bare marker `U:` (unsupported — the value
itself is dropped, only the marker is persisted). If you need
structured cargo durable in DBF/FILE, flatten it to a string before
assigning. In the USER sink the native Harbour value arrives
untouched.

## The event

Triggers and the USER sink receive a single hash:

```harbour
hEvent := { ;
   "timestamp" => tTimeStamp, ;
   "table"     => cTablePath, ;
   "alias"     => cAlias, ;
   "area"      => nWorkArea, ;
   "recno"     => nRecNo, ;
   "cmd"       => cCmd, ;
   "field"     => cFieldName, ;
   "old"       => xOldValue, ;
   "new"       => xNewValue, ;
   "value"     => xValue, ;
   "user"      => cUser, ;
   "machine"   => cMachine, ;
   "cargo"     => xCargo }
```

| Key | Type | Content |
|-----|------|---------|
| `timestamp` | Timestamp | Date and time of the event |
| `table` | C | Normalized absolute path of the audited table |
| `alias` | C | Work area alias (e.g. `"SALES"`) |
| `area` | N | Work area number |
| `recno` | N | Record number at the time of the event (0 if not applicable) |
| `cmd` | C | Command — see table below |
| `field` | C | Field name (empty if not applicable) |
| `old` | *native* | Previous value (`PUTVALUE`) — native Harbour type |
| `new` | *native* | New value (`PUTVALUE`) — native Harbour type |
| `value` | *native* | Read value (`GETVALUE`); same as `new` for `PUTVALUE` |
| `user` | C | Value set with `CDXEx_AuditUser()` |
| `machine` | C | Machine/terminal if known |
| `cargo` | * | Session cargo; also writable inside a trigger (`h["cargo"] := …`) |

- `old`, `new` and `value` carry the native Harbour value: the trigger
  compares numbers as numbers and dates as dates.
- In `GETVALUE`, `value` is the value read. In `PUTVALUE`, `value` is
  the new value.
- Passwords, keys and cryptographic material never travel in the event.

### Commands

| Command | When |
|---------|------|
| `CREATE` | Table created successfully |
| `OPEN` | Table opened successfully |
| `OPEN_DENIED` | Open rejected, e.g. wrong password; the error code goes in `cargo`, never the attempted password |
| `CLOSE` | Work area closed |
| `APPEND` | Record appended successfully, `recno` is the assigned record number |
| `PUTVALUE` | A field actually changed, with `old` and `new` |
| `DELETE` | Record marked as deleted |
| `RECALL` | Record unmarked as deleted |
| `ZAP` | Table emptied successfully; the event carries `recno_before` as an extra top-level key (not `cargo`) |
| `PACK` | Table compacted; the event carries `recno_before` and `recno_after` as extra top-level keys (not `cargo`) |
| `GETVALUE` | Field read, only when reads are enabled and the trigger fires |

`APPEND` generates its own event and the subsequent `PUTVALUE` calls for
each field filled in generate theirs with an empty `old`. They are not
coalesced into a single update event.

## The audit table

| Field | Type | Content |
|-------|------|---------|
| `SEQ` | `+` auto-increment | Sequence: real order and gap detection |
| `TIMESTAMP` | `@` | Date/time of the event |
| `TABLE` | `C 254` | Normalised absolute path of the audited table |
| `RECNO` | `N 10` | Record number at event time; 0 if not applicable |
| `CMD` | `C 12` | `PUTVALUE`, `OPEN_DENIED`, etc. |
| `FIELD` | `C 64` | Field name; empty if not applicable |
| `OLD` | `C 254` | Previous value, type-prefixed; `"_O:OLD"` if overflow → see `EXTRA` |
| `NEW` | `C 254` | New value, type-prefixed; in `GETVALUE`, the value read |
| `ID_USER` | `C 64` | User set with `CDXEx_AuditUser()` |
| `MACHINE` | `C 64` | Machine/terminal if known |
| `CARGO` | `C 254` | Free text or serialized value; `"_O:CARGO"` if overflow → see `EXTRA` |
| `EXTRA` | `M` | Length-prefixed overflow entries: `FIELD\t<N>\t<Nbytes>` concatenated |

A fresh `audit.dbf` gets a sibling `.cdx` with two production tags built
at creation time: `TAG SEQ ON SEQ` and `TAG TIMESTAMP ON TIMESTAMP`.
When reopening an existing `audit.dbf`, `CDXEx_InitAudit()` validates
the name, type **and** width of each column against this schema and
raises `2031 audit schema mismatch` if the table was created by an
incompatible version.

`OLD`, `NEW` and `CARGO` store the type together with the value, because
the number `1234`, the string `"1234"` and a date are not the same when
querying. The prefix is 2 bytes followed by the raw body:

```text
C:Juan Pérez              character
C:                        empty character ("")
N:1234.50                 numeric (integer or decimal)
N:                        NIL (empty body)
D:20261216                date (empty date: D:)
T:20261216124100123       timestamp (17 chars: YYYYMMDDHHMMSSFFF)
L:T                       logical .T.
L:F                       logical .F.
M:<memo text>             memo
M:                        empty memo
U:                        array / hash / object (stable placeholder)
```

The `N:` prefix doubles as both NIL and numeric: empty body is NIL,
digits are numeric. `C:` and `M:` both allow an empty body to
distinguish `""` / empty memo from NIL. `U:` is reserved for
unsupported types (array/hash/object); it is never NIL. Character
payloads are stored raw: `C:` and `M:` preserve the exact bytes
(including embedded control characters) in the DBF sink; the FILE sink
escapes TAB, LF, CR and `\\` on output but the serializer itself does
not mutate the body.

**Overflow caveat.** `OLD`/`NEW`/`CARGO` are inline `C254` columns
with memo overflow via `EXTRA`. A C254 value that starts with `"_O:"`
is a marker (`"_O:OLD"` / `"_O:NEW"` / `"_O:CARGO"`); the real
serialized value lives in `EXTRA` as a length-prefixed entry
(`FIELD\t<N>\t<Nbytes>`) that preserves any byte verbatim. See
[Audit DBF schema](#audit-dbf-schema-inline-c254--overflow-memo) for
the reader protocol.

The audit table never audits itself, even if its name matches a
registered bare name.

### Typical queries

```harbour
USE audit SHARED NEW ALIAS AUD

// What did Maria do
SET FILTER TO RTrim( AUD->ID_USER ) == "maria"
dbGoTop()

// Who touched salaries
SET FILTER TO "salaries" $ Lower( AUD->TABLE )
dbGoTop()

// Amount changes with before and after values
SET FILTER TO RTrim( AUD->CMD ) == "PUTVALUE" .AND. ;
              RTrim( AUD->FIELD ) == "AMOUNT"
dbGoTop()
```

If the audit is encrypted, open it with its password like any
DBFCDXEX table.

### Reading rows safely: `CDXEx_AuditReadRow()`

`OLD`, `NEW` and `CARGO` are typed-prefix serialized and may overflow
to `EXTRA`. Reading them raw means the application has to know the
prefix convention (`N:` / `C:` / `M:` / `L:T` / `L:F` / `D:` / `T:` /
`U:`) and the `_O:` marker + `EXTRA` parse. `CDXEx_AuditReadRow()`
does that for you.

```harbour
USE audit SHARED NEW ALIAS AUD
dbGoTop()
DO WHILE ! EoF()
   hRow := CDXEx_AuditReadRow()
   // hRow[ "OLD" ], hRow[ "NEW" ], hRow[ "CARGO" ] are native values:
   //   numbers, dates, timestamps, logicals, strings or NIL
   OutStd( AllTrim( AUD->CMD ), AllTrim( AUD->FIELD ), ;
           hb_CStr( hRow[ "OLD" ] ), "->", hb_CStr( hRow[ "NEW" ] ) )
   dbSkip()
ENDDO
```

**Contract.**

- Operates on the **current record** of the current work area. The
  work area must be an audit DBF: it needs the `OLD`, `NEW`, `CARGO`
  and `EXTRA` columns. Any RDD is fine (`DBFCDX`, `DBFCDXEX`).
- Does **not move the record pointer** and does not touch locks.
  Calling it in a loop is safe between `dbSkip()`s.
- Returns a hash with exactly three keys — `"OLD"`, `"NEW"`,
  `"CARGO"` — with values deserialized to the original Harbour type.
- A field whose inline column starts with `"_O:<FIELD>"` is resolved
  against `EXTRA` transparently.
- Errors are raised, never silenced:
  - `2001 EG_NOTABLE` — the current area is not a valid audit sink
    (missing one of `OLD`/`NEW`/`CARGO`/`EXTRA`).
  - `2031 EG_ARG` — an overflow marker has no matching `EXTRA`
    entry, the length header in `EXTRA` is malformed (non-digit,
    declared length past end of buffer), or the serialized prefix
    is unknown / malformed.

**Byte-exact round-trip.** Any payload — including values containing
`\t`, `\n`, `NUL`, high bytes or trailing spaces — comes back
byte-identical. The sink forces overflow for anything the C254
inline column cannot represent unambiguously (trailing space is the
only such case in practice), and the EXTRA walker reads exactly the
declared number of bytes, so no delimiter inside the payload can
confuse it. There is nothing the application has to do to opt in.

**Scope.** The helper reads `OLD` / `NEW` / `CARGO`. The other columns
(`SEQ`, `TIMESTAMP`, `TABLE`, `RECNO`, `CMD`, `FIELD`, `ID_USER`,
`MACHINE`) are plain inline values with no overflow — read them with
regular `FIELD->` access and `AllTrim()`.

## Codeblock rules

The trigger, the dynamic `CDXEx_AuditUser()` codeblock and the USER
sink are application code running inside the RDD. The contract is:

- **The selected work area is restored** when the codeblock returns,
  even if it raises an error. A trigger can query another table to build
  `cargo` without leaving the application in the wrong area.
- **The trigger must not move the pointer of the audited table.** Inside
  the trigger, read the audited table from the hash (`old`, `new`,
  `value`, `recno`), not by navigating its area. Querying other areas is
  fine.
- **The trigger filters, it does not veto.** It returns `.T.` to record
  the event and `.F.` to skip it. It never decides whether the operation
  is permitted.
- **A codeblock error is a strict failure**, like a sink failure: the
  error propagates and subsequent auditable writes fail until the audit
  is successfully re-initialised. A broken trigger is not silently
  treated as "do not record". In an audited read, if the trigger fails
  the value is not delivered.
- **The operation already happened.** The event is emitted after the RDD
  operation succeeded, so a trigger or sink error does not undo the data
  change: the application receives an error for a write that did succeed.
  Do not retry blindly — you will duplicate. This is the honest limit of
  having no transactions.
- **No re-entry.** An auditable operation launched from within the
  codeblock itself does not generate nested events. The trigger filters
  and annotates `cargo`; it is not a place to write audited data.
- **The trigger must be cheap.** If the table has reads enabled, it is
  evaluated on every field read. Keep conditions simple and direct.

`CDXEx_AuditBroken()` lets you diagnose whether the engine was halted by
a codeblock failure:

```harbour
IF CDXEx_AuditBroken()
   // Fix the trigger / AuditUser / USER sink, then re-initialise
   CDXEx_InitAudit( "DBF", "data\audit.dbf", cAuditPassword )
ENDIF
```

## Sink failures

The policy is strict by default:

- If an event must be recorded and the sink fails, an error is raised.
  No silent "partial auditing".
- After a failure, subsequent auditable writes fail until the audit is
  successfully re-initialised. This prevents unaudited changes from
  accumulating.
- On `OPEN`, if the event cannot be recorded the area is closed and an
  error is returned. On `CLOSE`, the close always completes and the
  audit error propagates afterwards.
- On an audited `GETVALUE`, if the read cannot be recorded the value is
  not delivered.

Durability limit: the event is emitted after the RDD operation. A power
cut between the buffer write and the flush can leave audit and data out
of sync. At critical points, call `dbCommit()` / flush. DBF provides no
transactions and the audit does not promise them either.

## Security and known limits

- **Values stored in clear.** By design nothing is masked: only
  authorised users access the audit and they can see everything. This is
  why the DBF sink should be encrypted and the FILE sink must be treated
  as a sensitive file.
- **Use a long password.** The current key derivation is lightweight. A
  long, random password is the difference between "keeps out the
  curious" and "holds up against someone who took the files".
- **Not MT-safe.** The audit state is process-global, like the rest of
  the library. Do not share across threads.
- **Cost of reads.** Auditing `GETVALUE` evaluates triggers on every
  field read of that table. Only sensitive tables and narrow conditions.
- **Volume.** Auditing everything on a hot table generates many rows.
  Per-field/per-user triggers and period rotation are the tools to
  control this: filter before recording, not after.
- **Backup and retention.** The audit is also copied in the backup and
  also expires: define how long each period is kept and who can access
  it.

## Complete recipe, start to finish

```harbour
#include "dbfcdxex.ch"

REQUEST DBFCDXEX

PROCEDURE Main()

   LOCAL cUser := Login()          // application user
   LOCAL cTerm := GetTerminalId()

   RDDSetDefault( "DBFCDXEX" )
   CDXEx_Setup( GetAppPassword() )

   // Sink: one table for everything, encrypted, monthly rotation
   CDXEx_InitAudit( "DBF", "data\audit.dbf", ;
      { "password" => GetAuditPassword(), "rotate" => "MONTH" } )

   CDXEx_AuditUser( cUser, cTerm )

   // Configuration: everything
   CDXEx_Audit( "config.dbf" )

   // Sales: amounts and large discounts
   CDXEx_Audit( "sales.dbf", {| h | h[ "field" ] == "AMOUNT" } )
   CDXEx_Audit( "sales.dbf", {| h | h[ "field" ] == "DISCOUNT" .AND. ;
                                    h[ "new" ] > 20 } )

   // Salaries: changes and who looks at high values
   CDXEx_Audit( "salaries.dbf", ;
      {| h | h[ "cmd" ] == "PUTVALUE" } )
   CDXEx_Audit( "salaries.dbf", ;
      {| h | h[ "cmd" ] == "GETVALUE" .AND. ;
             h[ "field" ] == "SALARY" .AND. ;
             h[ "value" ] > 100000 }, .T. )

   USE config   SHARED NEW
   USE sales    SHARED NEW
   USE salaries SHARED NEW

   // ... application runs as usual ...

   dbCloseAll()
   CDXEx_AuditUser( NIL )
   CDXEx_InitAudit( .F. )

RETURN
```

## Hook API (2.2)

2.2 exposes a public **C hook surface** over the I/O path that both
DBFCDX (stock Harbour) and DBFCDXEX share. A hook is a process-global
function pointer; when non-NULL it is called on every relevant buffer
just before it reaches the stock RDD. A hook may observe the bytes
(logging, metrics) or transform them in place (encryption, compression).
When NULL the overhead is zero — the branch disappears.

**Five public hooks** are published in `src/dbfcdxex.h`:

| Hook              | Fires on                                   |
|-------------------|--------------------------------------------|
| `hbcdxhook`       | every CDX page read/write                  |
| `hbcdxsort`       | REINDEX temp-sort slices                   |
| `hbdbfhook`       | every DBF record read/write (DBFCDXEX)     |
| `hbdbfmemohook`   | every FPT memo block read/write (DBFCDXEX) |
| `hbdbfsession`    | per-session register/unregister callback   |

The DBF/FPT hooks fire from DBFCDXEX overrides only (the DBFCDX path
that opens via `USE ... VIA "DBFCDX"` keeps records cleartext on
disk — DBFCDXEX wires the record and memo entry points directly).
The CDX page hook and the sort-temp hook fire from the shared DBFCDX
code, so a pure-DBFCDX client can plug in a cipher on the index
without pulling DBFCDXEX in.

**Chaining.** A module that installs a hook saves the previous pointer
and calls it from its own body, so hooks compose. Uninstalling restores
the saved pointer. DBFCDXEX itself uses this to layer AES-256-CTR on
top of whatever is already installed.

**Learn by example.**

- `samples/sample19.prg` + `sample19_glue.c` — logging-only hooks on
  CDX page, REINDEX sort, DBF and FPT. Writes one line per I/O to
  `sample19.log`. Build with `go_msvc64_usr sample19`.
- `samples/sample20.prg` + `sample20_glue.c` — a toy stream cipher
  (reduced-round ChaCha-like) that encrypts CDX pages via the hook
  alone. Illustrates that the hook surface is enough to plug *any*
  cipher in without touching the RDD. Build with
  `go_msvc64_usr sample20`.
- `tests/test_usrrdd_hooks.prg` — regression that chains logging on
  top of DBFCDXEX crypto.

**Scope and limits.** The hook surface covers the write path and the
steady-state read path. A few code paths DBFCDX uses to *open* a CDX
read header bytes through I/O entry points that bypass the page
hook; a production cipher that must round-trip a reopened `.cdx`
needs those paths wired too (DBFCDXEX does this in `dbfcdxex1.c`).
sample20 stops at the write path on purpose and is clear about it
in its header.
