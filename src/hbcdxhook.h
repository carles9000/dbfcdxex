/*-----------------------------------------------------------
  File ......: hbcdxhook.h
  Author.....: Carles Aubia <carles9000@gmail.com>
  Created....: 2026-12-27
  Modified...: 2026-12-27
  Version....: 0.1.0
  Description: Public hook API for CDX page I/O (DBFCDXEX 2.2).
               Allows an external layer to observe or transform
               every CDX index page right before write and right
               after read, without a hard fork of dbfcdx1.c.
  Usage      : #include "hbcdxhook.h"
               hb_cdxPageHookSet( myHook );   // register
               hb_cdxPageHookSet( NULL );     // unregister
  Notes      : Isolated in src/ for now. Upstream proposal
               (Harbour upstream patch) tracked as paso 8 of
               the DBFCDXEX 2.2 plan.
 -----------------------------------------------------------*/

/* #DBFCDXEX 2.2 — public hook API, paso 1 */

#ifndef HB_CDXHOOK_H_
#define HB_CDXHOOK_H_

#include "hbapi.h"
#include "hbapirdd.h"
#include "hbapifs.h"

HB_EXTERN_BEGIN

/* Hook invoked at every CDX index page I/O.
 *
 *   pCdxIndex opaque pointer to the CDX index descriptor
 *             (LPCDXINDEX internally).  The hook implementation
 *             knows the concrete type; the API keeps it opaque
 *             so this header does not drag in hbrddcdx.h.
 *   ulPage    page identifier as used by the RDD (byte offset in
 *             small-file CDX, page number << uiPageBits in large)
 *   pBuf      mutable page buffer (cleartext on write, ciphertext
 *             on read — the hook may transform it in place)
 *   nSize     size of the page buffer in bytes
 *   fWrite    HB_TRUE  : pBuf holds the page about to be written
 *             HB_FALSE : pBuf holds the page just read from disk
 *
 * Return HB_TRUE  to let the RDD proceed (normal case).
 * Return HB_FALSE to abort the operation (reserved for policy
 *                 layers — not exercised in paso 2).
 */
typedef HB_BOOL ( * HB_CDX_PAGE_HOOK )( void *    pCdxIndex,
                                        HB_ULONG  ulPage,
                                        HB_BYTE * pBuf,
                                        HB_SIZE   nSize,
                                        HB_BOOL   fWrite );

/* Register the page hook. Pass NULL to unregister.
 * Thread-model: the hook pointer is a process-global; callers
 * must install/remove it from a single thread at app startup
 * or under their own serialization. */
extern HB_EXPORT void             hb_cdxPageHookSet( HB_CDX_PAGE_HOOK pHook );

/* Return the currently registered hook, or NULL if none. */
extern HB_EXPORT HB_CDX_PAGE_HOOK hb_cdxPageHookGet( void );

HB_EXTERN_END

#endif /* HB_CDXHOOK_H_ */
