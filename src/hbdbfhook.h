/*-----------------------------------------------------------
  File ......: hbdbfhook.h
  Author.....: Carles Aubia <carles9000@gmail.com>
  Created....: 2026-12-27
  Modified...: 2026-12-27
  Version....: 0.1.0
  Description: Public hook API for DBF record and FPT memo
               block I/O (DBFCDXEX 2.2 paso 3).  One hook,
               two kinds: HB_DBF_HOOK_REC for DBF records,
               HB_DBF_HOOK_MEMO for FPT TEXT memo blocks.
  Usage      : #include "hbdbfhook.h"
               hb_dbfDataHookSet( myHook );
               hb_dbfDataHookSet( NULL );
  Notes      : Isolated in src/ for DBFCDXEX 2.2.  A later
               step may propose promoting this (and the
               CDX page hook from paso 2) upstream to Harbour.
 -----------------------------------------------------------*/

/* #DBFCDXEX 2.2 — public DBF/FPT data hook API, paso 3 */

#ifndef HB_DBFHOOK_H_
#define HB_DBFHOOK_H_

#include "hbapi.h"
#include "hbapirdd.h"
#include "hbapifs.h"

HB_EXTERN_BEGIN

/* Kind of payload passed to the hook.  Lets a single registered function
 * distinguish contexts for logging/policy without changing crypto behaviour.
 * The default DBFCDXEX implementation uses the same AES-CTR engine for both.
 */
#define HB_DBF_HOOK_REC    1    /* DBF record payload (uiRecordLen bytes) */
#define HB_DBF_HOOK_MEMO   2    /* FPT TEXT memo block payload            */

/* Hook invoked around DBF record and FPT TEXT memo block I/O.
 *
 *   pArea   opaque pointer to the area descriptor (LPCDXEXAREA in the
 *           DBFCDXEX implementation).  The hook knows its own concrete
 *           type; this header keeps it opaque to avoid dragging RDD
 *           internals into every caller.
 *   nonce   pre-mixed offset to pass to the underlying crypto engine.
 *           Caller decides the nonce space (DBF records vs FPT blocks).
 *   uKind   HB_DBF_HOOK_REC or HB_DBF_HOOK_MEMO (see above).
 *   pBuf    mutable payload buffer (cleartext on write, ciphertext on
 *           read; the hook may transform it in place).
 *   nSize   size of pBuf in bytes.
 *   fWrite  HB_TRUE  : pBuf holds the plaintext about to be written
 *           HB_FALSE : pBuf holds the ciphertext just read from disk
 *
 * Return HB_TRUE  to let the RDD proceed (normal case).
 * Return HB_FALSE to abort (reserved for policy layers).
 */
typedef HB_BOOL ( * HB_DBF_DATA_HOOK )( void *      pArea,
                                        HB_FOFFSET  nonce,
                                        HB_UCHAR    uKind,
                                        HB_BYTE *   pBuf,
                                        HB_SIZE     nSize,
                                        HB_BOOL     fWrite );

/* Register the DBF/FPT data hook.  Pass NULL to unregister.
 * Thread-model: process-global pointer; install/remove from a single
 * thread at app startup or under caller-supplied serialization.         */
extern HB_EXPORT void             hb_dbfDataHookSet( HB_DBF_DATA_HOOK pHook );

/* Return the currently registered hook, or NULL. */
extern HB_EXPORT HB_DBF_DATA_HOOK hb_dbfDataHookGet( void );

HB_EXTERN_END

#endif /* HB_DBFHOOK_H_ */
