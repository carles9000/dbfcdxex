/*-----------------------------------------------------------
  File ......: hbcdxsort.h
  Author.....: Carles Aubia <carles9000@gmail.com>
  Created....: 2026-12-27
  Modified...: 2026-12-27
  Version....: 0.1.0
  Description: Public hook API for CDX REINDEX sort temporary
               file I/O (DBFCDXEX 2.2 paso 4).
  Usage      : #include "hbcdxsort.h"
               hb_cdxSortHookSet( myHook );
               hb_cdxSortHookSet( NULL );
  Notes      : Isolated in src/ for DBFCDXEX 2.2.
 -----------------------------------------------------------*/

/* #DBFCDXEX 2.2 — public CDX sort-temp hook API, paso 4 */

#ifndef HB_CDXSORT_H_
#define HB_CDXSORT_H_

#include "hbapi.h"
#include "hbapirdd.h"
#include "hbapifs.h"

HB_EXTERN_BEGIN

/* Hook invoked around REINDEX sort-temp slice I/O.
 *
 *   pCdxArea  opaque pointer to the CDX area that owns the sort (CDXAREA *
 *             internally; LPCDXEXAREA shares the same pointer because
 *             CDXAREA is its first member).
 *   pBuf      mutable slice buffer (cleartext on write, ciphertext on read).
 *   nSize     slice size in bytes.
 *   nFilePos  absolute offset of pBuf inside the sort temp file.  Used as
 *             streaming-cipher position so partial reads re-align with
 *             the original keystream.
 *   fWrite    HB_TRUE on write path, HB_FALSE on read path.  AES-CTR is
 *             symmetric so the default hook ignores it, but a USRRDD may
 *             wish to distinguish paths (metrics, policy).
 *
 * Return HB_TRUE to let the RDD proceed (normal case).
 * Return HB_FALSE reserved for policy abort (not exercised here).
 */
typedef HB_BOOL ( * HB_CDX_SORT_HOOK )( void *      pCdxArea,
                                        HB_BYTE *   pBuf,
                                        HB_SIZE     nSize,
                                        HB_FOFFSET  nFilePos,
                                        HB_BOOL     fWrite );

/* Register the sort-temp hook.  Pass NULL to unregister.
 * Thread-model: process-global pointer; install/remove from a single
 * thread at app startup or under caller-supplied serialization.         */
extern HB_EXPORT void             hb_cdxSortHookSet( HB_CDX_SORT_HOOK pHook );

/* Return the currently registered hook, or NULL. */
extern HB_EXPORT HB_CDX_SORT_HOOK hb_cdxSortHookGet( void );

HB_EXTERN_END

#endif /* HB_CDXSORT_H_ */
