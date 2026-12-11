# dbfcdx1.c maintenance

## Why this copy exists

DBFCDXEX encrypts CDX index pages. All CDX page traffic in Harbour funnels
through two static functions in `dbfcdx1.c` (`hb_cdxIndexPageRead` and
`hb_cdxIndexPageWrite`). Harbour's RDD inheritance (`hb_rddInheritEx`) only
lets a child RDD override the public method table; there is no hook a child
can use to intercept index page I/O. That is why this library carries
Harbour's `dbfcdx1.c` verbatim plus a few `#ifdef HB_CDXEX` blocks.

## What was changed

Everything is greppable with `HB_CDXEX`:

- `hb_cdxIndexPageWrite` (~line 1119): encrypt the page buffer before write.
- `hb_cdxIndexPageRead` (~line 1155): decrypt the page buffer after read.
- RDD registration block (end of file): disabled under `HB_CDXEX`; the child
  RDD registers `DBFCDXEX` itself.
- Minor compiler warning fixes (see git history).

## How it builds

- `dbfcdxex1.c` does `#define HB_CDXEX` and then `#include "dbfcdx1.c"`: the
  engine is compiled inside `dbfcdxex1.o` with the hooks active and the
  registration suppressed.
- `dbfcdxex.hbp` also compiles `src/dbfcdx1.c` standalone to provide the
  plain `DBFCDX` driver.
- One source file, two compilations.

## Refresh procedure (when Harbour updates dbfcdx1.c)

1. Download the new `dbfcdx1.c` from Harbour master
   (`src/rdd/dbfcdx/dbfcdx1.c`).
2. Find what changed upstream since the last refresh: check Harbour's
   ChangeLog for the commits that touched `src/rdd/dbfcdx/dbfcdx1.c`,
   or diff the new file against our copy ignoring the `#ifdef HB_CDXEX`
   blocks.
3. Apply those upstream changes onto our copy, keeping every
   `#ifdef HB_CDXEX` block intact.
4. Record the upstream commit you refreshed to in the git commit message.
5. Rebuild the library on all platforms and run the full sample suite.
   Push only when everything is green.

## Long term

If Harbour ever accepts an official index page I/O hook, this copy can be
dropped with no change to the on-disk format.
