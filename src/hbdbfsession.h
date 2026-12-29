/*-----------------------------------------------------------
  File ......: hbdbfsession.h
  Author.....: Carles Aubia <carles9000@gmail.com>
  Created....: 2026-12-28
  Modified...: 2026-12-28
  Version....: 0.1.0
  Description: Public hook API for DBF audit session identity
               (user + cargo).  DBFCDXEX 2.2 paso 5.
  Usage      : #include "hbdbfsession.h"
               hb_dbfSessionHookSet( mySessionHook );
               hb_dbfSessionHookSet( NULL );
  Notes      : Isolated TU; upstream-eligible shape.
 -----------------------------------------------------------*/

/* #DBFCDXEX 2.2 — public DBF audit session hook, paso 5 */

#ifndef HB_DBFSESSION_H_
#define HB_DBFSESSION_H_

#include "hbapi.h"
#include "hbapiitm.h"

HB_EXTERN_BEGIN

/* Session identity resolver.
 *
 *   ppUser   out.  On success, caller receives a newly-allocated PHB_ITEM
 *                  (string or any item understood by the sink) that
 *                  identifies the current session user, or NULL if the
 *                  session carries no user.  Ownership transfers to the
 *                  caller.
 *   ppCargo  out.  Same contract, for an optional per-session cargo payload
 *                  (merged into the event only when the trigger did not
 *                  already set 'cargo').
 *
 * Return HB_TRUE on success (ppUser and/or ppCargo possibly NULL if the
 * session has no identity to publish — that is not an error).
 * Return HB_FALSE if resolution failed (e.g. a user codeblock raised); the
 * caller marks the audit engine as broken and rejects subsequent events.
 */
typedef HB_BOOL ( * HB_DBF_SESSION_HOOK )( PHB_ITEM * ppUser,
                                            PHB_ITEM * ppCargo );

/* Register the session hook.  Pass NULL to unregister.
 * Thread-model: process-global pointer; install/remove from a single
 * thread at app startup or under caller-supplied serialization.         */
extern HB_EXPORT void                hb_dbfSessionHookSet( HB_DBF_SESSION_HOOK pHook );

/* Return the currently registered hook, or NULL. */
extern HB_EXPORT HB_DBF_SESSION_HOOK hb_dbfSessionHookGet( void );

HB_EXTERN_END

#endif /* HB_DBFSESSION_H_ */
