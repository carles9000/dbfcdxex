# Performance: plain vs encrypted - DBFCDXEX v2.2

What encryption costs in practice. Identical operations on the same
table as plain DBFCDX and as DBFCDXEX with AES-256. Absolute times
depend on the machine; read the deltas, not just the percentages.

## Windows, MSVC64 (maintainer's machine, 2026-12-22)

`samples/sample13.prg` - 100,000 records, 20,000 seeks, 50,000 updates:

| operation | DBFCDX (ms) | DBFCDXEX (ms) | overhead |
|-----------|-------------|---------------|----------|
| open      | 0.30        | 0.70          | +133.3%  |
| read      | 393         | 410           | +4.3%    |
| seeks     | 317         | 337           | +6.3%    |
| updates   | 726         | 767           | +5.6%    |

`samples/sample14.prg`, N = 100,000 records (7 fields incl. memo),
3-tag CDX index:

| operation                      | plain      | encrypted  | overhead |
|--------------------------------|------------|------------|----------|
| Sequential read-all            | 337 ms     | 354 ms     | +5.0%    |
| Random GOTO x 10,000           | 76 ms      | 77 ms      | +1.3%    |
| Update 1 field / all recs      | 804 ms     | 840 ms     | +4.5%    |
| INDEX ON x 3 tags              | 99 ms      | 140 ms     | +41.4%   |
| SEEK x 10,000                  | 161 ms     | 169 ms     | +5.0%    |
| Update 1 field / 1 rec         | 3 ms       | 8 ms       | see note |

One-time conversions on the same table: `CDXEX_EncryptTable` 1.68 s,
`CDXEX_DecryptTable` 1.73 s. `CDXEX_IsOurSign` / `CDXEX_Check` are
sub-millisecond.

Note on the single-record update: at 3 ms the plain run is pure cache,
so the 8 ms encrypted run is dominated by fixed per-operation crypto
setup, not by throughput. Bulk operations are the honest signal.

## Linux, gcc (2026-12-11)

`samples/sample13.prg`, same parameters:

| operation                    | DBFCDX (ms) | DBFCDXEX (ms) | overhead |
|------------------------------|-------------|---------------|----------|
| open (average of 10)         | 0.00        | 0.00          | ~0%      |
| read (full scan, 100k recs)  | 47          | 55            | +17.0%   |
| seeks (20,000 random)        | 67          | 55            | -17.9%   |
| updates (50,000 random)      | 48          | 75            | +56.3%   |

Same workload, much faster storage: on this box the plain baseline is
so fast that the fixed crypto cost shows as a bigger percentage. That
is exactly why the percentages differ between platforms.

## How to read this

- **The crypto cost per record is fixed and tiny.** The absolute delta
  is nearly identical everywhere: 50,000 random updates cost +27 ms on
  Linux and +41 ms on Windows; a 100k sequential scan costs +8 ms and
  +17 ms. Roughly half a microsecond of AES per record touched.
- **The percentage depends on your disk, not on the crypto.** Fast
  NVMe / page-cache: higher ratio. Real disks or network drives: the
  crypto hides under I/O latency and the ratio shrinks to single
  digits.
- **Seeks and GOTOs are free either way.** The CDX page cache serves
  them; pages are decrypted only when read from disk.
- **Indexing pays once** (+41%): new index pages are encrypted as they
  are written.
- **One-time operations are one-time.** Encrypting or decrypting a
  100k-record table in place takes under two seconds.
- **2.2 hooks cost nothing when unused.** The five public hooks
  (`hbcdxhook`, `hbcdxsort`, `hbdbfhook`, `hbdbfmemohook`,
  `hbdbfsession`) sit on a NULL-pointer branch; with no hook
  installed the generated code is a single conditional jump. The
  DBFCDXEX crypto itself is a hook consumer, so these numbers
  already include one layer of indirection.

## Reproduce it yourself

```
cd samples
go_msvc64 sample14      :: Windows, full interactive report (arg N, default 100000)
go_msvc64 sample13      :: Windows, headless table
./go_gcc.sh sample13    :: Linux / gcc
```
