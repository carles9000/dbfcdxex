/*-----------------------------------------------------------
  File ......: cdxex_audit.h
  Author.....: Charly 9000
  Created....: 2026-12-16
  Modified...: 2026-12-16
  Version....: 2.0.0
  Description: Public interface of the DBFCDXEX audit module.
               Sprint 1 only exposes the Harbour-level API via
               HB_FUNCs; the C-level hooks for the RDD overrides
               (cdxex_audit_is_registered, cdxex_audit_dispatch)
               land in Sprint 2.
  Usage      : included by dbfcdxex1.c once Sprint 2 wires the hooks
  Notes      : Sink modes and command tags are declared here so the
               RDD overrides can reference them without duplicating
               the enums.
 -----------------------------------------------------------*/

#ifndef CDXEX_AUDIT_H_
#define CDXEX_AUDIT_H_

#include "hbapi.h"
#include "hbdbfsession.h"

typedef enum
{
   CDXEX_SINK_NONE = 0,
   CDXEX_SINK_DBF  = 1,
   CDXEX_SINK_FILE = 2,
   CDXEX_SINK_USER = 3
} CDXEX_SINK;

typedef enum
{
   CDXEX_CMD_CREATE      = 0,
   CDXEX_CMD_OPEN        = 1,
   CDXEX_CMD_OPEN_DENIED = 2,
   CDXEX_CMD_CLOSE       = 3,
   CDXEX_CMD_APPEND      = 4,
   CDXEX_CMD_PUTVALUE    = 5,
   CDXEX_CMD_DELETE      = 6,
   CDXEX_CMD_RECALL      = 7,
   CDXEX_CMD_ZAP         = 8,
   CDXEX_CMD_PACK        = 9,
   CDXEX_CMD_GETVALUE    = 10,
   CDXEX_CMD_COUNT_      = 11
} CDXEX_CMD;

/* Canonical name for the command tag (uppercase, no padding). */
extern const char * cdxex_audit_cmd_name( CDXEX_CMD cmd );

/* Resolve a command name to its enum value. Returns -1 if unknown. */
extern int cdxex_audit_cmd_from_name( const char * szName );

/* ---------- C-level API for the RDD overrides ------------------------
 * These functions are called from dbfcdxex1.c hooks.  Safe to invoke at
 * any time; they early-out when no sink is active or no trigger matches.
 * --------------------------------------------------------------------- */

/* Resolve whether a table path has any registered trigger.  Populates
 * *pfAudited (TRUE if at least one trigger matches) and *pfReadAudited
 * (TRUE if at least one matching trigger has lRead==.T.).  Called once
 * at OPEN/CREATE time by the RDD hooks and the result is cached in the
 * work area.  Any argument pointer may be NULL (skipped). */
extern void cdxex_audit_resolve_for( const char * szTablePath,
                                      HB_BOOL * pfAudited,
                                      HB_BOOL * pfReadAudited );

/* Emit a single event from an RDD hook.
 *   szTablePath : real path as known by the work area (not normalized)
 *   cmd         : one of CDXEX_CMD_*
 *   szField     : field name or NULL (write hooks for PUTVALUE/GETVALUE)
 *   pOld, pNew  : Harbour items (caller owns) or NULL; copied into event
 *   pExtras     : optional hash of extra keys to merge (owned by caller)
 *   pSessHook   : session identity hook captured by the work area at OPEN
 *                 time (DBFCDXEX 2.2 paso 5).  NULL = no session resolver
 *                 (e.g. OPEN_DENIED before area is attached).
 * Returns HB_SUCCESS if the sink accepted (or no trigger matched);
 * HB_FAILURE propagates the sink's rejection so the caller can flag the
 * work area as sticky-failed and return HB_FAILURE from the RDD hook.  */
extern HB_ERRCODE cdxex_audit_emit_c( const char * szTablePath,
                                       CDXEX_CMD cmd,
                                       const char * szField,
                                       PHB_ITEM pOld,
                                       PHB_ITEM pNew,
                                       PHB_ITEM pExtras,
                                       HB_DBF_SESSION_HOOK pSessHook );

/* #DBFCDXEX 2.2 paso 7: return the DBFCDXEX default session identity hook
 * so the OPEN/CREATE of a DBFCDXEX area can bind it directly into the
 * per-area snapshot, without touching the global registry.             */
extern HB_DBF_SESSION_HOOK cdxex_audit_default_session_hook( void );

#endif /* CDXEX_AUDIT_H_ */
