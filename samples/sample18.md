# sample20 - WITH AUDIT real-world

End-to-end showcase of the one-liner

```harbour
USE ( cTable ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS HR ;
     PASSWORD DATA_PASS WITH AUDIT bAuditBlock
```

collapsed by the preprocessor into a single `dbUseAreaEx()` call
(DBFCDXEX 2.0, commit `983db57`). The same six business operations
run against the same `employees.dbf` three times, wired to a
different audit sink each run.

## What each scene demonstrates

| Scene | Sink | Trigger block | Written to |
|---|---|---|---|
| 1 | `DBF`  | `{\| h \| h["field"] == "SALARY" }` | encrypted `audit.dbf` (separate `AUDIT_PASS`) |
| 2 | `FILE` | `NIL` (all fields) | plaintext `audit.log` (TSV) |
| 3 | `USER` | `{\| h \| h["cmd"] != "GETVALUE" }` | application codeblock (live) |

The sink is the **only** thing that changes between scenes. The
business code (`runBusinessOps`) is a single function reused by all
three. That is the point: swapping a sink is one line; the
application is not rewritten.

## The three dimensions in one scene

Every scene exercises the three independent dimensions of the audit
engine:

```harbour
CDXEx_InitAudit( "DBF", cAudit, { "password" => AUDIT_PASS } )   // 1. sink
CDXEx_AuditUser( "maria", "hr-terminal-1" )                      // 3. user

USE ( cTable ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS HR ;
     PASSWORD DATA_PASS WITH AUDIT {| h | h["field"] == "SALARY" } // 2. table reg.
```

- **Sink** is the `WHERE` of the audit: one DBF, one file, one block.
- **Table registration** (the block after `WITH AUDIT`) is the
  `WHAT`: a per-table filter.
- **Session user** (`CDXEx_AuditUser`) is the `WHO`, stamped on every
  event.

## Expected output

Each scene prints a short footer followed by three `PASS|FAIL`
assertions; the sample ends with a totals line and, in interactive
mode, opens a `Browse()` on the encrypted `audit.dbf` from scene 1
(press `ESC` to exit).

Pass `--auto` (or `/auto`) to skip the final `Browse()` and the
preceding `inkey(0)`. Intended for CI and headless suites — the
`cls` on startup is also skipped so the full run is captured on
stdout.

```
Scene 1 - DBF sink (encrypted audit.dbf)
  -> employees after: 4 rows; audit.dbf rows: 6 (SALARY-only trigger)
  PASS S1 employees has 4 rows after append
  PASS S1 encrypted audit.dbf has 6 rows total
  PASS S1 exactly 3 PUTVALUE events (SALARY only)

Scene 2 - FILE sink (TSV log)
  tail of sample20_data\audit.log:
    ...PUTVALUE SALARY ...  jordi  ops-shell
    ...PUTVALUE HIRED  ...  jordi  ops-shell
    ...CLOSE           ...  jordi  ops-shell
  -> audit.log lines: 11 (no trigger -> every change recorded)
  PASS S2 audit.log has 11 lines total
  PASS S2 8 PUTVALUE lines (all fields recorded)
  PASS S2 audit.log exists and is plaintext

Scene 3 - USER sink (live codeblock)
  ALERT HR     recno=1 SALARY  82,000 -> 120,000 by anna
  ALERT HR     recno=4 SALARY       0 -> 145,000 by anna
  -> events delivered: 11 | salary alerts (>= 100000): 2
  PASS S3 USER sink received 11 events
  PASS S3 2 salary alerts fired (Maria + Lluis)
  PASS S3 every event carries user='anna'

Tests: 9 total | 9 passed | 0 failed

Opening Browse() on sample20_data\audit.dbf  (press ESC to exit)
```

Row-count differences are not noise:

- Scene 1's **6 rows** come from three SALARY `PUTVALUE` events plus
  `OPEN`, `APPEND` and `CLOSE` — the per-table trigger filters
  `PUTVALUE` events only, lifecycle events pass through.
- Scene 2's **11 lines** are the same six plus five extra `PUTVALUE`s
  for `ROLE`, `NAME`, `ID` and `HIRED`.
- Scene 3's **2 alerts** fire on Maria's raise (82k → 120k) and on
  Lluis's hire (0 → 145k). Jordi's raise (65k → 72k) stays below
  the cap and does not alert.

## Why the data table is re-created per scene

Scenes share one `employees.dbf`. Without a reset, the second scene
would find Maria already at 120k and `REPLACE SALARY WITH 120000`
would be a no-op (DBFCDXEX does not emit `PUTVALUE` when the value
does not change). `buildEmployees()` is called at the top of every
scene to put the table back at the baseline, so each scene reports
the same event counts independently of run order.

## Security caveat visible in the output

Scene 2's log shows that `audit.log` is **plaintext**. The `SALARY`
values travel in the clear. This is the trade-off made explicit in
the manual: a FILE sink is fine for ops traces but it is not a
replacement for an encrypted DBF sink when the audited values
themselves are sensitive.

## Files produced

After a full run, `sample20_data/` contains:

| File | Contents |
|---|---|
| `employees.dbf` + `.cdx` | encrypted data table (uses `DATA_PASS`) |
| `audit.dbf` + `.cdx` | encrypted audit, scene 1 output (uses `AUDIT_PASS`) |
| `audit.log` | plaintext TSV, scene 2 output |

Scene 3 leaves no files: its sink is in-process.
