/*-----------------------------------------------------------
  File ......: cdxex_audit.c
  Author.....: Charly 9000
  Created....: 2026-12-16
  Modified...: 2026-12-16
  Version....: 2.0.0
  Description: DBFCDXEX 2.0 audit core (Sprint 1 of
               .claude/plans/plan_auditoria.md).
               Implements the Harbour-facing API and the USER
               sink, plus trigger evaluation.  Does NOT yet wire
               the RDD overrides (that is Sprint 2) and only
               exposes stubs for the DBF/FILE sinks.
               Public HB functions:
                  CDXEx_InitAudit( [.T./.F./cMode] [, cDest|bBlock] [, xOpts] ) -> .T.
                  CDXEx_Audit( cTable [, bBlock|NIL] [, lRead] )               -> .T.
                  CDXEx_AuditUser( [cUser|bBlock|NIL] [, xCargo] )              -> xPrev
                  CDXEx_AuditEmit( cTable, cCmd [, hExtra] )                    -> .T.
               The last one is the test entry point used by the
               sample until Sprint 2 wires real RDD hooks.
  Usage      : linked into libdbfcdxex; referenced from Harbour
               applications once Sprint 1 is published.
  Notes      : All global state lives in this translation unit as
               file-scope statics plus Harbour-GC-managed items.
               Registered with hb_vmAtQuit for clean shutdown.
 -----------------------------------------------------------*/

#include "cdxex_audit.h"

#include "hbapi.h"
#include "hbapierr.h"
#include "hbapiitm.h"
#include "hbapifs.h"
#include "hbapirdd.h"
#include "hbdate.h"
#include "hbvm.h"
#include "hbstack.h"
#include "hbset.h"
#include "hbrdddbf.h"
#include "hbdbfsession.h"  /* #DBFCDXEX 2.2 paso 5 — session identity hook */

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#if defined( HB_OS_WIN )
#  include <windows.h>
#else
#  include <time.h>
#endif

/* ---------- Sprint 0: engine profiler -------------------------------- *
 *
 * Low-overhead per-phase accumulator used to locate the real hot spots
 * in the audit emit path.  Measurements are collected in CPU ticks via
 * the OS high-resolution counter, converted to ms/us only in the
 * Harbour-side reporter (`CDXEx_AuditProfile()`), so each fence costs
 * one SUB + ADD plus the OS counter call (`QueryPerformanceCounter` on
 * Windows, `clock_gettime( CLOCK_MONOTONIC )` elsewhere).  The fences
 * are ALWAYS ACTIVE: there is no runtime switch; the overhead is paid
 * on every emit.  On Windows this is ~10 QPC calls per event in the
 * hot path -- negligible compared to `SELF_FLUSH` (~1.7 ms/event) but
 * worth documenting honestly.  Counters start at zero and are never
 * reported until the caller invokes `CDXEx_AuditProfile()`.           */

typedef enum
{
   PROF_TOTAL             =  0,
   PROF_IDENTITY          =  1,
   PROF_TRIGGER           =  2,
   PROF_SESSION           =  3,
   PROF_FILTER            =  4,
   PROF_HASH_BUILD        =  5,
   PROF_SINK_OPEN         =  6,
   PROF_SINK_APPEND       =  7,
   PROF_SINK_WRITE        =  8,
   PROF_SINK_FLUSH        =  9,
   PROF_SINK_WRITE_MEMO   = 10,
   PROF_SINK_WRITE_PLAIN  = 11,
   PROF_N_                = 12
} CDXEX_PROF_PHASE;

static const char * const s_szProfNames[ PROF_N_ ] = {
   "total", "identity", "trigger", "session",
   "filter", "hash_build", "sink_open", "sink_append", "sink_write",
   "sink_flush", "sink_write_memo", "sink_write_plain"
};

static HB_U64 s_profAcc  [ PROF_N_ ] = { 0 };
static HB_U64 s_profCount[ PROF_N_ ] = { 0 };

#if defined( HB_OS_WIN )
static HB_U64 s_profFreq = 0;
static HB_U64 s_prof_ticks( void )
{
   LARGE_INTEGER t;
   if( ! s_profFreq )
   {
      LARGE_INTEGER f;
      QueryPerformanceFrequency( &f );
      s_profFreq = ( HB_U64 ) f.QuadPart;
   }
   QueryPerformanceCounter( &t );
   return ( HB_U64 ) t.QuadPart;
}
static double s_prof_ticks_to_ms( HB_U64 nTicks )
{
   if( ! s_profFreq ) return 0.0;
   return ( ( double ) nTicks * 1000.0 ) / ( double ) s_profFreq;
}
#else
static HB_U64 s_prof_ticks( void )
{
   struct timespec ts;
   clock_gettime( CLOCK_MONOTONIC, &ts );
   return ( HB_U64 ) ts.tv_sec * 1000000000ULL + ( HB_U64 ) ts.tv_nsec;
}
static double s_prof_ticks_to_ms( HB_U64 nTicks )
{
   return ( double ) nTicks / 1000000.0;
}
#endif

#define PROF_START( var )   HB_U64 var = s_prof_ticks()
#define PROF_STOP( phase, var ) \
   do { \
      s_profAcc[ ( phase ) ]   += s_prof_ticks() - ( var ); \
      s_profCount[ ( phase ) ] += 1; \
   } while( 0 )


/* Forward decls for helpers defined further down. */
static void s_event_set( PHB_ITEM pEvent, const char * szKey, PHB_ITEM pValue );
static void s_event_set_owned( PHB_ITEM pEvent, const char * szKey, PHB_ITEM pValue );
static void s_dbf_close( void );
static void s_file_close( void );
static HB_BOOL s_has_path_sep( const char * szIn );
static void    s_make_absolute( const char * szIn, char * szOut, HB_SIZE nOut );
static HB_BOOL s_sink_fsync( void );
static HB_U32  s_sink_flush_every( void );

/* ---------- Command names --------------------------------------------- */

static const char * s_szCmdNames[ CDXEX_CMD_COUNT_ ] = {
   "CREATE",
   "OPEN",
   "OPEN_DENIED",
   "CLOSE",
   "APPEND",
   "PUTVALUE",
   "DELETE",
   "RECALL",
   "ZAP",
   "PACK",
   "GETVALUE"
};

const char * cdxex_audit_cmd_name( CDXEX_CMD cmd )
{
   if( ( int ) cmd >= 0 && ( int ) cmd < CDXEX_CMD_COUNT_ )
      return s_szCmdNames[ cmd ];
   return "UNKNOWN";
}

int cdxex_audit_cmd_from_name( const char * szName )
{
   int i;
   if( ! szName )
      return -1;
   for( i = 0; i < CDXEX_CMD_COUNT_; ++i )
   {
      if( hb_stricmp( szName, s_szCmdNames[ i ] ) == 0 )
         return i;
   }
   return -1;
}

/* ---------- Module state ---------------------------------------------- */
/* All state is file-scope.  Not thread-safe (matches the library's
 * current MT story -- documented limitation).                            */

static CDXEX_SINK s_eSink = CDXEX_SINK_NONE;

/* Destination:
 *   USER -> codeblock item (owned).
 *   DBF  -> file path (string item, owned).  Sprint 3.
 *   FILE -> file path (string item, owned).  Sprint 3.
 */
static PHB_ITEM s_pSinkDest = NULL;

/* Options hash (DBF/FILE): {'password'=>cPass,'rotate'=>'MONTH'|...} */
static PHB_ITEM s_pSinkOpts = NULL;

/* Triggers: Harbour array of hashes:
 *   { 'table' => "normalized/identity",
 *     'block' => bBlock | NIL,
 *     'lRead' => .F. | .T. } */
static PHB_ITEM s_pTriggers = NULL;

/* User session state — per-thread (DBFCDXEX 2.2 paso 5 — B).  Each OS
 * thread gets its own slot, so two threads can CDXEx_AuditUser() with
 * different identities and each one's audited writes resolve to the
 * right user.  Release callback frees the stored items at thread exit.
 * NOTE: s_pUser / s_pCargo are now macros that pass through the TSD
 * accessor so existing s_release(&...) / s_setItem(&...) call-sites
 * (which take PHB_ITEM *) keep working unchanged.                      */
typedef struct
{
   PHB_ITEM pUser;    /* string | codeblock | NIL  */
   PHB_ITEM pCargo;   /* session-level cargo       */
} CDXEX_SESS_TSD, * PCDXEX_SESS_TSD;

static void s_sess_tsd_release( void * Cargo )
{
   PCDXEX_SESS_TSD p = ( PCDXEX_SESS_TSD ) Cargo;
   if( p->pUser  ) hb_itemRelease( p->pUser  );
   if( p->pCargo ) hb_itemRelease( p->pCargo );
   p->pUser = p->pCargo = NULL;
}

static HB_TSD_NEW( s_sessTSD, sizeof( CDXEX_SESS_TSD ), NULL, s_sess_tsd_release );

#define s_pUser    ( ( ( PCDXEX_SESS_TSD ) hb_stackGetTSD( &s_sessTSD ) )->pUser  )
#define s_pCargo   ( ( ( PCDXEX_SESS_TSD ) hb_stackGetTSD( &s_sessTSD ) )->pCargo )

static HB_BOOL s_fInit   = HB_FALSE;

/* Sprint 6: sticky engine-wide broken state.  Set TRUE when any user
 * codeblock (trigger, CDXEx_AuditUser block, USER sink) fails or a
 * trigger returns a non-logical.  While TRUE, cdxex_audit_emit_c()
 * returns HB_FAILURE so the RDD layer marks the work area and the
 * caller sees the error.  Cleared by a successful CDXEx_InitAudit()
 * with an explicit mode.                                               */
static HB_BOOL s_fUserBroken = HB_FALSE;

/* ---------- Sprint 3 sink state -------------------------------------- */

/* Alias used by the DBF sink for its own work area.  A cdxex table with
 * this alias never emits audit events (anti-recursion via s_sink_in).  */
#define CDXEX_SINK_ALIAS "CDXEX_AUDIT_SINK"

/* Anti-recursion: TRUE while the DBF sink is calling its own dbAppend /
 * dbPutField.  The RDD overrides check it before resolving audit state
 * so audit.dbf never audits itself.                                    */
static HB_BOOL s_fInSink = HB_FALSE;

/* Sprint 8 (Fase D.1): TRUE while a user codeblock (trigger, AuditUser
 * dynamic block, USER sink block) is being evaluated.  The RDD overrides
 * check it alongside s_fInSink so audited work inside the user block is
 * silently ignored instead of recursing back into dispatch.            */
static HB_BOOL s_fInUserBlock = HB_FALSE;

/* Sprint 8 (Fase D.2): description of the most recent user codeblock
 * error captured by s_eval_user_block.  Non-empty while the engine is
 * in broken state; cleared on InitAudit.                                */
static char s_szLastUserError[ 256 ] = "";

/* Rotation period cached from the last resolved file path.  When
 * s_eSink == DBF this string carries the YYYYMM / YYYY / "" marker that
 * s_dbf_resolve_name used last.  Mismatch at emit time triggers a
 * reopen of the sink.                                                  */
static char s_szRotStamp[ 16 ] = "";

/* Resolved concrete path for the current period (with rotation suffix
 * applied).  Empty when the sink hasn't been opened yet.               */
static char s_szDbfPath[ HB_PATH_MAX + 16 ] = "";

/* B1: events accumulated since the last successful SELF_FLUSH on the
 * DBF sink.  Reset to 0 on every forced flush (threshold reached,
 * s_dbf_close, rotation).  Counter is per-sink, not per-table, not
 * process-global.                                                       */
static HB_U32 s_nFlushPending = 0;

/* Field indexes in the audit.dbf schema (1-based).  Cached at open. */
static HB_USHORT s_nFldSeq   = 0;
static HB_USHORT s_nFldTime  = 0;
static HB_USHORT s_nFldTable = 0;
static HB_USHORT s_nFldRecno = 0;
static HB_USHORT s_nFldCmd   = 0;
static HB_USHORT s_nFldField = 0;
static HB_USHORT s_nFldOld   = 0;
static HB_USHORT s_nFldNew   = 0;
static HB_USHORT s_nFldUser  = 0;
static HB_USHORT s_nFldMach  = 0;
static HB_USHORT s_nFldCargo = 0;
static HB_USHORT s_nFldExtra = 0;

/* FILE sink file handle (one open handle per period). */
static PHB_FILE  s_pFileHandle = NULL;

/* ---------- Low-level helpers ----------------------------------------- */

static void s_release( PHB_ITEM * ppItem )
{
   if( *ppItem )
   {
      hb_itemRelease( *ppItem );
      *ppItem = NULL;
   }
}

static void s_setItem( PHB_ITEM * ppDest, PHB_ITEM pSrc )
{
   if( *ppDest )
      hb_itemRelease( *ppDest );
   *ppDest = pSrc ? hb_itemNew( pSrc ) : NULL;
}

/* Normalize a table identity.  Rules:
 *   - path-shaped inputs (have a separator) -> resolved to absolute path
 *     via s_make_absolute, so that registering with "data/sales" and
 *     emitting from an area opened as "C:\proj\data\sales" match.
 *   - backslashes -> forward slashes.
 *   - Windows: lowercased (case-insensitive FS).
 *   - Linux/macOS: case preserved.
 *   - strip trailing ".dbf".
 *   - no trailing slash.
 * Writes into szOut (capacity nOut).  Returns szOut.                    */
static char * s_normalize_identity( const char * szIn, char * szOut, HB_SIZE nOut )
{
   HB_SIZE      i, nLen;
   char         szTmp[ HB_PATH_MAX + 16 ];
   const char * szSrc = szIn;

   if( ! szIn || ! *szIn || nOut == 0 )
   {
      if( nOut )
         szOut[ 0 ] = '\0';
      return szOut;
   }

   if( s_has_path_sep( szIn ) )
   {
      s_make_absolute( szIn, szTmp, sizeof( szTmp ) );
      szSrc = szTmp;
   }

   nLen = strlen( szSrc );
   if( nLen >= nOut )
      nLen = nOut - 1;

   for( i = 0; i < nLen; ++i )
   {
      char c = szSrc[ i ];
      if( c == '\\' )
         c = '/';
#if defined( HB_OS_WIN )
      else
         c = ( char ) tolower( ( unsigned char ) c );
#endif
      szOut[ i ] = c;
   }
   szOut[ nLen ] = '\0';

   /* strip trailing ".dbf" (case-insensitive on Windows, exact elsewhere) */
   if( nLen >= 4 )
   {
      const char * szExt = szOut + nLen - 4;
#if defined( HB_OS_WIN )
      if( szExt[ 0 ] == '.' && szExt[ 1 ] == 'd' &&
          szExt[ 2 ] == 'b' && szExt[ 3 ] == 'f' )
#else
      if( strcmp( szExt, ".dbf" ) == 0 || strcmp( szExt, ".DBF" ) == 0 )
#endif
      {
         szOut[ nLen - 4 ] = '\0';
         nLen -= 4;
      }
   }

   /* strip trailing slash */
   while( nLen > 0 && szOut[ nLen - 1 ] == '/' )
   {
      szOut[ --nLen ] = '\0';
   }

   return szOut;
}

static HB_BOOL s_has_path_sep( const char * szIn )
{
   while( *szIn )
   {
      if( *szIn == '/' || *szIn == '\\' )
         return HB_TRUE;
      ++szIn;
   }
   return HB_FALSE;
}

/* Resolve szIn to an absolute path by prepending CWD when the input is
 * relative.  Detects absolute inputs starting with '/', '\\' or "X:".
 * Does not collapse '.' or '..' segments -- callers are expected to use
 * the same shape at register and at emit time.                          */
static void s_make_absolute( const char * szIn, char * szOut, HB_SIZE nOut )
{
   HB_SIZE nIn;
   HB_BOOL fAbs;

   if( ! szIn || ! *szIn || nOut == 0 )
   {
      if( nOut ) szOut[ 0 ] = '\0';
      return;
   }

   nIn  = strlen( szIn );
   fAbs = ( szIn[ 0 ] == '/' || szIn[ 0 ] == '\\' );
   if( ! fAbs && nIn >= 2 && szIn[ 1 ] == ':' )
      fAbs = HB_TRUE;

   if( fAbs )
   {
      hb_strncpy( szOut, szIn, nOut - 1 );
   }
   else
   {
      char    szCwd[ HB_PATH_MAX + 1 ];
      HB_SIZE nCwd;
      szCwd[ 0 ] = '\0';
      hb_fsCurDirBuff( 0, szCwd, sizeof( szCwd ) );
      nCwd = strlen( szCwd );
      if( nCwd + 1 + nIn < nOut )
      {
         memcpy( szOut, szCwd, nCwd );
         szOut[ nCwd ] = '/';
         memcpy( szOut + nCwd + 1, szIn, nIn );
         szOut[ nCwd + 1 + nIn ] = '\0';
      }
      else
      {
         hb_strncpy( szOut, szIn, nOut - 1 );
      }
   }
}

/* Extract bare name (last path component) of a normalized identity. */
static const char * s_bare_name( const char * szNorm )
{
   const char * p = strrchr( szNorm, '/' );
   return p ? p + 1 : szNorm;
}

/* Does a registered identity match the target?
 *   - Registered path  -> matches iff absolute-normalized paths are
 *     byte-exact equal.  Both inputs are assumed to have already been
 *     routed through s_normalize_identity (which resolves to absolute).
 *   - Registered name  -> matches iff target's bare name equals it.    */
static HB_BOOL s_identity_match( const char * szReg,
                                  const char * szTargetNorm )
{
   if( ! szReg || ! szTargetNorm )
      return HB_FALSE;

   if( s_has_path_sep( szReg ) )
      return strcmp( szReg, szTargetNorm ) == 0;

   return strcmp( s_bare_name( szTargetNorm ), szReg ) == 0;
}

/* ---------- State lifecycle ------------------------------------------- */

static void s_audit_init_once( void )
{
   if( s_fInit )
      return;
   s_pTriggers = hb_itemArrayNew( 0 );
   s_fInit = HB_TRUE;
}

static void s_audit_atquit( void * cargo )
{
   HB_SYMBOL_UNUSED( cargo );
   s_fInSink = HB_TRUE;   /* guard against emit-on-close loops */
   s_dbf_close();
   s_file_close();
   s_fInSink = HB_FALSE;
   s_release( &s_pSinkDest );
   s_release( &s_pSinkOpts );
   s_release( &s_pTriggers );
   s_release( &s_pUser );
   s_release( &s_pCargo );
   s_eSink = CDXEX_SINK_NONE;
   s_fInit = HB_FALSE;
}

static void s_audit_atquit_register( void )
{
   static HB_BOOL s_fRegistered = HB_FALSE;
   if( ! s_fRegistered )
   {
      hb_vmAtQuit( ( HB_INIT_FUNC ) s_audit_atquit, NULL );
      s_fRegistered = HB_TRUE;
   }
}

/* ---------- Trigger registry ------------------------------------------ */

/* Remove every trigger whose 'table' key matches szIdent.  Called by
 * CDXEx_Audit( cTable, NIL ). */
static void s_triggers_remove_table( const char * szIdent )
{
   HB_SIZE i;
   if( ! s_pTriggers )
      return;
   i = hb_arrayLen( s_pTriggers );
   while( i > 0 )
   {
      PHB_ITEM pEntry = hb_arrayGetItemPtr( s_pTriggers, i );
      if( pEntry && HB_IS_HASH( pEntry ) )
      {
         PHB_ITEM pTbl = hb_hashGetCItemPtr( pEntry, "table" );
         if( pTbl && HB_IS_STRING( pTbl ) &&
             strcmp( hb_itemGetCPtr( pTbl ), szIdent ) == 0 )
         {
            hb_arrayDel( s_pTriggers, i );
            hb_arraySize( s_pTriggers, hb_arrayLen( s_pTriggers ) - 1 );
         }
      }
      --i;
   }
}

static void s_triggers_add( const char * szIdent, PHB_ITEM pBlock, HB_BOOL lRead )
{
   PHB_ITEM pEntry;

   if( ! s_pTriggers )
      return;

   pEntry = hb_hashNew( NULL );
   s_event_set_owned( pEntry, "table", hb_itemPutC( NULL, szIdent ) );
   if( pBlock && ( HB_IS_BLOCK( pBlock ) || HB_IS_EVALITEM( pBlock ) ) )
      s_event_set( pEntry, "block", pBlock );
   else
      s_event_set_owned( pEntry, "block", hb_itemPutNil( NULL ) );
   s_event_set_owned( pEntry, "lRead", hb_itemPutL( NULL, lRead ) );

   hb_arrayAddForward( s_pTriggers, pEntry );
   hb_itemRelease( pEntry );
}

/* Collect pointers to all triggers that match a given normalized target.
 * Returns a *new* array (caller owns) of hash items.                    */
static PHB_ITEM s_triggers_for( const char * szTargetNorm )
{
   PHB_ITEM pOut = hb_itemArrayNew( 0 );
   HB_SIZE  i, n;

   if( ! s_pTriggers )
      return pOut;

   n = hb_arrayLen( s_pTriggers );
   for( i = 1; i <= n; ++i )
   {
      PHB_ITEM pEntry = hb_arrayGetItemPtr( s_pTriggers, i );
      if( pEntry && HB_IS_HASH( pEntry ) )
      {
         PHB_ITEM pReg = hb_hashGetCItemPtr( pEntry, "table" );
         if( pReg && HB_IS_STRING( pReg ) &&
             s_identity_match( hb_itemGetCPtr( pReg ), szTargetNorm ) )
         {
            hb_arrayAdd( pOut, pEntry );
         }
      }
   }
   return pOut;
}

/* ---------- Event construction ---------------------------------------- */

/* Build the base event hash with the standard keys.  Caller enriches
 * with command-specific extras before dispatch.                          */
static PHB_ITEM s_event_new( const char * szTablePath, const char * szCmd )
{
   PHB_ITEM pEvent = hb_hashNew( NULL );
   long     lJulian = 0, lMilli = 0;

   hb_timeStampGet( &lJulian, &lMilli );

   s_event_set_owned( pEvent, "timestamp", hb_itemPutTDT( NULL, lJulian, lMilli ) );
   s_event_set_owned( pEvent, "table",     hb_itemPutC( NULL, szTablePath ? szTablePath : "" ) );
   s_event_set_owned( pEvent, "cmd",       hb_itemPutC( NULL, szCmd ? szCmd : "" ) );
   s_event_set_owned( pEvent, "alias",     hb_itemPutC( NULL, "" ) );
   s_event_set_owned( pEvent, "area",      hb_itemPutNI( NULL, 0 ) );
   s_event_set_owned( pEvent, "recno",     hb_itemPutNL( NULL, 0 ) );
   s_event_set_owned( pEvent, "field",     hb_itemPutC( NULL, "" ) );
   s_event_set_owned( pEvent, "old",       hb_itemPutNil( NULL ) );
   s_event_set_owned( pEvent, "new",       hb_itemPutNil( NULL ) );
   s_event_set_owned( pEvent, "value",     hb_itemPutNil( NULL ) );
   s_event_set_owned( pEvent, "user",      hb_itemPutC( NULL, "" ) );
   s_event_set_owned( pEvent, "machine",   hb_itemPutC( NULL, "" ) );
   s_event_set_owned( pEvent, "cargo",     hb_itemPutNil( NULL ) );

   return pEvent;
}

/* Set key = value (overwrites if present).  Caller-owned items are copied
 * by hb_hashAdd; we release our temporary key item.  pValue is NOT
 * released -- it belongs to the caller (typically a hash element we read
 * from elsewhere).                                                      */
static void s_event_set( PHB_ITEM pEvent, const char * szKey, PHB_ITEM pValue )
{
   PHB_ITEM pKey = hb_itemPutC( NULL, szKey );
   hb_hashAdd( pEvent, pKey, pValue );
   hb_itemRelease( pKey );
}

/* Overwrite helper that *takes ownership* of a transient value item built
 * by the caller (typically via hb_itemPutC/NI/NL on NULL).              */
static void s_event_set_owned( PHB_ITEM pEvent, const char * szKey, PHB_ITEM pValue )
{
   PHB_ITEM pKey = hb_itemPutC( NULL, szKey );
   hb_hashAdd( pEvent, pKey, pValue );
   hb_itemRelease( pKey );
   hb_itemRelease( pValue );
}

/* Fill user/machine/cargo on pEvent from session state. */
/* Sprint 6: safe evaluation of a user codeblock through the Harbour
 * wrapper __CdxexEvalUser.  The wrapper saves/restores Select(), traps
 * errors with BEGIN SEQUENCE and (optionally) validates a logical
 * return value.  On failure it sets the engine-wide broken flag so
 * cdxex_audit_emit_c() refuses subsequent events until the engine is
 * reinitialised.                                                       */
static HB_BOOL s_eval_user_block( PHB_ITEM pBlock, PHB_ITEM pEvent,
                                  HB_BOOL fWantLogical, PHB_ITEM * ppValue )
{
   PHB_ITEM pWantLog;
   PHB_ITEM pWithEv;
   PHB_ITEM pNilEv = NULL;
   PHB_ITEM pRet;
   HB_BOOL  fOk = HB_FALSE;
   HB_BOOL  fPrevInUser;

   if( ppValue ) *ppValue = NULL;

   if( ! pBlock || ! ( HB_IS_BLOCK( pBlock ) || HB_IS_EVALITEM( pBlock ) ) )
   {
      s_fUserBroken = HB_TRUE;
      hb_strncpy( s_szLastUserError, "not a codeblock",
                  sizeof( s_szLastUserError ) - 1 );
      return HB_FALSE;
   }

   pWantLog = hb_itemPutL( NULL, fWantLogical );
   pWithEv  = hb_itemPutL( NULL, pEvent != NULL );
   if( ! pEvent )
      pNilEv = hb_itemNew( NULL );   /* pass NIL hash placeholder */

   /* Sprint 8 Fase D.1: re-entrance guard around the user block.         */
   fPrevInUser     = s_fInUserBlock;
   s_fInUserBlock  = HB_TRUE;

   pRet = hb_itemDoC( "__CDXEXEVALUSER", 4,
                      pBlock,
                      pEvent ? pEvent : pNilEv,
                      pWantLog,
                      pWithEv );

   s_fInUserBlock = fPrevInUser;

   if( pRet && HB_IS_ARRAY( pRet ) && hb_arrayLen( pRet ) == 2 )
   {
      PHB_ITEM pOk  = hb_arrayGetItemPtr( pRet, 1 );
      PHB_ITEM pVal = hb_arrayGetItemPtr( pRet, 2 );
      if( pOk && HB_IS_LOGICAL( pOk ) && hb_itemGetL( pOk ) )
      {
         fOk = HB_TRUE;
         if( ppValue && pVal )
            *ppValue = hb_itemNew( pVal );
      }
      else if( pVal && HB_IS_STRING( pVal ) )
      {
         /* Sprint 8 Fase D.2: cache reason for later hb_errRT_BASE.      */
         hb_strncpy( s_szLastUserError, hb_itemGetCPtr( pVal ),
                     sizeof( s_szLastUserError ) - 1 );
      }
      else
         hb_strncpy( s_szLastUserError, "codeblock failed",
                     sizeof( s_szLastUserError ) - 1 );
   }
   else
      hb_strncpy( s_szLastUserError, "codeblock wrapper returned bad shape",
                  sizeof( s_szLastUserError ) - 1 );

   if( pRet )    hb_itemRelease( pRet );
   if( pNilEv )  hb_itemRelease( pNilEv );
   hb_itemRelease( pWantLog );
   hb_itemRelease( pWithEv );

   if( ! fOk )
      s_fUserBroken = HB_TRUE;

   return fOk;
}

/* #DBFCDXEX 2.2 paso 5 — default session hook.  Replicates the pre-paso5
 * inline resolver of s_pUser / s_pCargo (string or codeblock returning
 * user/cargo hash or user string).  Installed into hb_dbfSessionHookSet
 * from hb_cdxexRddInit via cdxex_audit_session_register_default.  A
 * USRRDD may override by installing its own hook after RddInit (or by
 * clearing it with NULL).                                                */
static HB_BOOL hb_cdxexSessionHook( PHB_ITEM * ppUser, PHB_ITEM * ppCargo )
{
   PHB_ITEM pUserResolved  = NULL;
   PHB_ITEM pCargoResolved = NULL;
   HB_BOOL  fOk            = HB_TRUE;

   if( s_pUser )
   {
      if( HB_IS_BLOCK( s_pUser ) || HB_IS_EVALITEM( s_pUser ) )
      {
         PHB_ITEM pRet = NULL;
         if( s_eval_user_block( s_pUser, NULL, HB_FALSE, &pRet ) )
         {
            if( pRet && HB_IS_HASH( pRet ) )
            {
               PHB_ITEM pU = hb_hashGetCItemPtr( pRet, "user" );
               PHB_ITEM pC = hb_hashGetCItemPtr( pRet, "cargo" );
               if( pU )  pUserResolved  = hb_itemNew( pU );
               if( pC )  pCargoResolved = hb_itemNew( pC );
            }
            else if( pRet && HB_IS_STRING( pRet ) )
               pUserResolved = hb_itemNew( pRet );
         }
         else
            fOk = HB_FALSE;
         if( pRet )
            hb_itemRelease( pRet );
      }
      else if( HB_IS_STRING( s_pUser ) )
         pUserResolved = hb_itemNew( s_pUser );
   }

   if( ! pCargoResolved && s_pCargo )
      pCargoResolved = hb_itemNew( s_pCargo );

   if( ppUser )   *ppUser  = pUserResolved;
   else if( pUserResolved ) hb_itemRelease( pUserResolved );

   if( ppCargo )  *ppCargo = pCargoResolved;
   else if( pCargoResolved ) hb_itemRelease( pCargoResolved );

   return fOk;
}

/* #DBFCDXEX 2.2 paso 7 — expose the default resolver so hb_cdxexOpen /
 * hb_cdxexCreate can bind it directly into the per-area snapshot.  No
 * side effect on the global registry.                                   */
HB_DBF_SESSION_HOOK cdxex_audit_default_session_hook( void )
{
   return hb_cdxexSessionHook;
}

/* Sprint 8 Fase A: called BEFORE the trigger loop so user/machine/cargo
 * are visible to the trigger codeblock.  Returns HB_FAILURE if the dynamic
 * CDXEx_AuditUser block raises or returns garbage, so s_audit_dispatch
 * can abort and the RDD hooks propagate the failure.  'cargo' from the
 * session only overrides event's cargo when the event does not carry one
 * (the trigger wins over session).                                      */
static HB_ERRCODE s_event_fill_session( PHB_ITEM pEvent,
                                         HB_DBF_SESSION_HOOK pSessHook )
{
   HB_ERRCODE rc = HB_SUCCESS;

   /* machine -- COMPUTERNAME on Windows, HOSTNAME elsewhere */
   {
      char szHost[ 128 ];
      szHost[ 0 ] = '\0';
      if( ! hb_getenv_buffer( "COMPUTERNAME", szHost, sizeof( szHost ) ) )
         hb_getenv_buffer( "HOSTNAME", szHost, sizeof( szHost ) );
      s_event_set_owned( pEvent, "machine", hb_itemPutC( NULL, szHost ) );
   }

   /* #DBFCDXEX 2.2 paso 5 — user + cargo via per-area session hook.  The
    * caller captures the hook pointer at OPEN time from the global
    * registry and passes it in; NULL = no session resolver (OPEN_DENIED
    * before the area is attached, or no hook was ever registered).      */
   {
      PHB_ITEM pUserResolved  = NULL;
      PHB_ITEM pCargoResolved = NULL;

      if( pSessHook != NULL )
      {
         if( ! pSessHook( &pUserResolved, &pCargoResolved ) )
            rc = HB_FAILURE;
      }

      if( pUserResolved )
         s_event_set_owned( pEvent, "user", pUserResolved );

      /* Only overwrite cargo if the trigger didn't already set one.      */
      if( pCargoResolved )
      {
         PHB_ITEM pExisting = hb_hashGetCItemPtr( pEvent, "cargo" );
         if( ! pExisting || HB_IS_NIL( pExisting ) )
            s_event_set_owned( pEvent, "cargo", pCargoResolved );
         else
            hb_itemRelease( pCargoResolved );
      }
   }

   return rc;
}

/* ---------- Sprint 3: typed value serializer ------------------------- */

/* Serialize a Harbour item to a typed string "<T>:<repr>".  Format:
 *   U:                   unsupported (array/hash/object)
 *   N:                   NIL (empty body)
 *   L:T  / L:F           logical
 *   N:<number>           numeric (%ld for ints, %.15g for doubles)
 *   D:YYYYMMDD           date (empty date -> D:)
 *   T:YYYYMMDDHHMMSSFFF  timestamp (17 chars after "T:")
 *   C:<raw>              character string (raw bytes; FILE sink escapes TAB/LF)
 *   C:                   empty character string (prefix without body)
 *   M:<raw>              memo string -- only when caller signals fMemo
 * Returns an owned PHB_ITEM (string).  Never returns NULL.               */
static PHB_ITEM s_serialize_value( PHB_ITEM pValue, HB_BOOL fMemo )
{
   char szBuf[ 64 ];

   if( ! pValue || HB_IS_NIL( pValue ) )
      return hb_itemPutC( NULL, "N:" );

   if( HB_IS_LOGICAL( pValue ) )
      return hb_itemPutC( NULL, hb_itemGetL( pValue ) ? "L:T" : "L:F" );

   if( HB_IS_TIMESTAMP( pValue ) )
   {
      long lJulian = 0, lMilli = 0;
      hb_itemGetTDT( pValue, &lJulian, &lMilli );
      szBuf[ 0 ] = 'T';
      szBuf[ 1 ] = ':';
      hb_timeStampStrRawPut( szBuf + 2, lJulian, lMilli );
      szBuf[ 2 + 17 ] = '\0';
      return hb_itemPutC( NULL, szBuf );
   }

   if( HB_IS_DATE( pValue ) )
   {
      long lJulian = hb_itemGetDL( pValue );
      szBuf[ 0 ] = 'D';
      szBuf[ 1 ] = ':';
      if( lJulian == 0 )
         szBuf[ 2 ] = '\0';
      else
      {
         hb_dateDecStr( szBuf + 2, lJulian );
         szBuf[ 10 ] = '\0';
      }
      return hb_itemPutC( NULL, szBuf );
   }

   if( HB_IS_NUMERIC( pValue ) )
   {
      if( HB_IS_INTEGER( pValue ) || HB_IS_LONG( pValue ) )
         hb_snprintf( szBuf, sizeof( szBuf ), "N:%ld", ( long ) hb_itemGetNL( pValue ) );
      else
         hb_snprintf( szBuf, sizeof( szBuf ), "N:%.15g", hb_itemGetND( pValue ) );
      return hb_itemPutC( NULL, szBuf );
   }

   if( HB_IS_STRING( pValue ) )
   {
      HB_SIZE   nSrc = hb_itemGetCLen( pValue );
      HB_SIZE   nOut = nSrc + 2;
      PHB_ITEM  pRet = hb_itemNew( NULL );
      char *    pBuf = ( char * ) hb_xgrab( nOut + 1 );
      pBuf[ 0 ] = fMemo ? 'M' : 'C';
      pBuf[ 1 ] = ':';
      if( nSrc > 0 )
         memcpy( pBuf + 2, hb_itemGetCPtr( pValue ), nSrc );
      pBuf[ nOut ] = '\0';
      hb_itemPutCLPtr( pRet, pBuf, nOut );
      return pRet;
   }

   return hb_itemPutC( NULL, "U:" );
}

/* Escape a raw byte buffer for TSV output: \ \\, TAB \t, LF \n, CR \r.
 * Returns a freshly allocated null-terminated C string (hb_xgrab).      */
static char * s_tsv_escape( const char * szIn, HB_SIZE nLen )
{
   char *  pOut;
   HB_SIZE i, nCap = nLen * 2 + 1;

   pOut = ( char * ) hb_xgrab( nCap );
   nCap = 0;
   for( i = 0; i < nLen; ++i )
   {
      unsigned char c = ( unsigned char ) szIn[ i ];
      switch( c )
      {
         case '\\': pOut[ nCap++ ] = '\\'; pOut[ nCap++ ] = '\\'; break;
         case '\t': pOut[ nCap++ ] = '\\'; pOut[ nCap++ ] = 't';  break;
         case '\n': pOut[ nCap++ ] = '\\'; pOut[ nCap++ ] = 'n';  break;
         case '\r': pOut[ nCap++ ] = '\\'; pOut[ nCap++ ] = 'r';  break;
         default:
            if( c < 0x20 )
            {
               /* escape other control chars as hex */
               nCap += ( HB_SIZE ) hb_snprintf( pOut + nCap, 5, "\\x%02x", c );
            }
            else
               pOut[ nCap++ ] = ( char ) c;
      }
   }
   pOut[ nCap ] = '\0';
   return pOut;
}

/* ---------- Sprint 3: rotation + path resolution --------------------- */

/* Return rotation mode from s_pSinkOpts: "MONTH", "YEAR" or "NONE".  */
static const char * s_sink_rotation( void )
{
   PHB_ITEM pMode;
   if( ! s_pSinkOpts || ! HB_IS_HASH( s_pSinkOpts ) )
      return "NONE";
   pMode = hb_hashGetCItemPtr( s_pSinkOpts, "rotate" );
   if( ! pMode || ! HB_IS_STRING( pMode ) )
      return "NONE";
   if( hb_stricmp( hb_itemGetCPtr( pMode ), "MONTH" ) == 0 ) return "MONTH";
   if( hb_stricmp( hb_itemGetCPtr( pMode ), "YEAR"  ) == 0 ) return "YEAR";
   return "NONE";
}

/* Compute the rotation stamp for the current local time.  For MONTH:
 *   "YYYYMM".  For YEAR: "YYYY".  For NONE: "".                       */
static void s_stamp_now( const char * szMode, char * szOut, HB_SIZE nOut )
{
   long lJulian = 0, lMilli = 0;
   int  iYear = 0, iMonth = 0, iDay = 0;

   if( ! szOut || nOut == 0 )
      return;

   szOut[ 0 ] = '\0';
   if( strcmp( szMode, "NONE" ) == 0 )
      return;

   hb_timeStampGet( &lJulian, &lMilli );
   hb_dateDecode( lJulian, &iYear, &iMonth, &iDay );

   if( strcmp( szMode, "MONTH" ) == 0 )
      hb_snprintf( szOut, nOut, "%04d%02d", iYear, iMonth );
   else if( strcmp( szMode, "YEAR" ) == 0 )
      hb_snprintf( szOut, nOut, "%04d", iYear );
}

/* Build the concrete file path for the sink from the base path in
 * s_pSinkDest and the current rotation stamp.  Also writes the stamp
 * into *pszStampOut so the caller can cache it.  For MONTH:
 *   /path/audit.dbf -> /path/audit_YYYYMM.dbf                         */
static void s_resolve_path( char * szOut, HB_SIZE nOut, char * szStampOut )
{
   const char * szBase;
   const char * szMode;
   char         szStamp[ 16 ];
   HB_SIZE      nBase, nDot;
   const char * p;

   szOut[ 0 ]      = '\0';
   if( szStampOut ) szStampOut[ 0 ] = '\0';

   if( ! s_pSinkDest || ! HB_IS_STRING( s_pSinkDest ) )
      return;

   szBase = hb_itemGetCPtr( s_pSinkDest );
   szMode = s_sink_rotation();
   s_stamp_now( szMode, szStamp, sizeof( szStamp ) );

   if( szStamp[ 0 ] == '\0' )
   {
      hb_strncpy( szOut, szBase, nOut - 1 );
      if( szStampOut ) hb_strncpy( szStampOut, "", 1 );
      return;
   }

   /* Find last '.' after the last path separator. */
   nBase = strlen( szBase );
   nDot  = nBase;
   p = szBase + nBase;
   while( p > szBase )
   {
      --p;
      if( *p == '/' || *p == '\\' )
         break;
      if( *p == '.' )
      {
         nDot = ( HB_SIZE )( p - szBase );
         break;
      }
   }

   if( nDot < nBase )
      hb_snprintf( szOut, nOut, "%.*s_%s%s",
                   ( int ) nDot, szBase, szStamp, szBase + nDot );
   else
      hb_snprintf( szOut, nOut, "%s_%s", szBase, szStamp );

   if( szStampOut ) hb_strncpy( szStampOut, szStamp, 15 );
}

/* ---------- Sprint 3: DBF sink --------------------------------------- */

/* Build the audit.dbf field structure as a Harbour array of
 * { name, type, len, dec } sub-arrays.                                 */
static PHB_ITEM s_dbf_build_struct( void )
{
   PHB_ITEM pArr = hb_itemArrayNew( 12 );
   int      i;
   struct   { const char * name; const char * type; int len; int dec; } fields[] = {
      { "SEQ",       "+",   4, 0 },
      { "TIMESTAMP", "@",   8, 0 },
      { "TABLE",     "C", 254, 0 },
      { "RECNO",     "N",  10, 0 },
      { "CMD",       "C",  12, 0 },
      { "FIELD",     "C",  64, 0 },
      { "OLD",       "C", 254, 0 },
      { "NEW",       "C", 254, 0 },
      { "ID_USER",   "C",  64, 0 },
      { "MACHINE",   "C",  64, 0 },
      { "CARGO",     "C", 254, 0 },
      { "EXTRA",     "M",  10, 0 }
   };

   for( i = 0; i < 12; ++i )
   {
      PHB_ITEM pFld = hb_itemArrayNew( 4 );
      hb_arraySetC(  pFld, 1, fields[ i ].name );
      hb_arraySetC(  pFld, 2, fields[ i ].type );
      hb_arraySetNI( pFld, 3, fields[ i ].len );
      hb_arraySetNI( pFld, 4, fields[ i ].dec );
      hb_itemArrayPut( pArr, i + 1, pFld );
      hb_itemRelease( pFld );
   }
   return pArr;
}

/* Cache field indexes by scanning the open area.  Returns HB_SUCCESS if
 * every expected field is present, HB_FAILURE otherwise.               */
static HB_ERRCODE s_dbf_cache_field_indexes( AREAP pArea )
{
   static const struct {
      const char * szName;
      HB_USHORT    uiType;
      HB_USHORT    uiLen;
   } expect[ 12 ] = {
      { "SEQ",       HB_FT_AUTOINC,     4 },
      { "TIMESTAMP", HB_FT_TIMESTAMP,   8 },
      { "TABLE",     HB_FT_STRING,    254 },
      { "RECNO",     HB_FT_LONG,       10 },
      { "CMD",       HB_FT_STRING,     12 },
      { "FIELD",     HB_FT_STRING,     64 },
      { "OLD",       HB_FT_STRING,    254 },
      { "NEW",       HB_FT_STRING,    254 },
      { "ID_USER",   HB_FT_STRING,     64 },
      { "MACHINE",   HB_FT_STRING,     64 },
      { "CARGO",     HB_FT_STRING,    254 },
      { "EXTRA",     HB_FT_MEMO,       10 }
   };
   HB_USHORT * pOut[ 12 ] = {
      &s_nFldSeq, &s_nFldTime, &s_nFldTable, &s_nFldRecno, &s_nFldCmd,
      &s_nFldField, &s_nFldOld, &s_nFldNew, &s_nFldUser, &s_nFldMach,
      &s_nFldCargo, &s_nFldExtra
   };
   int i;

   for( i = 0; i < 12; ++i )
   {
      HB_USHORT uiIdx = hb_rddFieldIndex( pArea, expect[ i ].szName );
      *pOut[ i ] = uiIdx;
      if( uiIdx == 0 )
         return HB_FAILURE;
      if( uiIdx <= pArea->uiFieldCount )
      {
         LPFIELD pFld = pArea->lpFields + ( uiIdx - 1 );
         if( pFld->uiType != expect[ i ].uiType ||
             pFld->uiLen  != expect[ i ].uiLen )
            return HB_FAILURE;
      }
   }
   return HB_SUCCESS;
}

/* Close the DBF sink if open.  Called at rotation, atquit, when
 * InitAudit(.F.) is invoked and when the sink mode changes (Sprint 7:
 * no longer guarded by s_eSink so that switching from DBF to USER/FILE
 * actually releases the audit.dbf work area; and uses
 * hb_rddGetAliasNumber instead of hb_rddSelectWorkAreaAlias so a missing
 * alias -- e.g. the caller already did dbCloseAll -- is silent rather
 * than raising "Alias does not exist").                                */
static void s_dbf_close( void )
{
   int iPrev;
   int iAliasArea = 0;

   iPrev = hb_rddGetCurrentWorkAreaNumber();

   if( hb_rddGetAliasNumber( CDXEX_SINK_ALIAS, &iAliasArea ) == HB_SUCCESS &&
       iAliasArea > 0 &&
       hb_rddSelectWorkAreaNumber( iAliasArea ) == HB_SUCCESS )
   {
      AREAP pArea = ( AREAP ) hb_rddGetCurrentWorkAreaPointer();
      if( pArea )
      {
         /* B1: drain any pending grouped flush before closing.  Mirrors
          * the per-event path (FLUSH + opt-in fsync).  Failure here is
          * deliberately swallowed: close must always finish releasing
          * the area, and the sticky-error state already reflects any
          * prior flush failure that bumped s_nFlushPending out of sync. */
         if( s_nFlushPending > 0 )
         {
            SELF_FLUSH( pArea );
            if( s_sink_fsync() )
            {
               DBFAREAP pDbfArea = ( DBFAREAP ) pArea;
               if( pDbfArea->pDataFile )
                  hb_fileCommit( pDbfArea->pDataFile );
               if( pDbfArea->fHasMemo && pDbfArea->pMemoFile )
                  hb_fileCommit( pDbfArea->pMemoFile );
            }
         }
         SELF_UNLOCK( pArea, NULL );
         SELF_CLOSE( pArea );
         hb_rddReleaseCurrentArea();
      }
   }
   if( iPrev > 0 )
      hb_rddSelectWorkAreaNumber( iPrev );

   s_szDbfPath[ 0 ]   = '\0';
   s_szRotStamp[ 0 ]  = '\0';
   s_nFlushPending    = 0;
}

extern void hb_cdxexSetPendingPasswordC( const char * szPass );
extern const char * hb_cdxexGetGeneralPasswordC( void );
extern void         hb_cdxexRefreshAuditAll( void );
extern void         hb_cdxexClearAuditSinkErrorAll( void );

/* Arm the per-table pending password used by DBFCDXEX for the next
 * USE/CREATE call.  Thin wrapper around hb_cdxexSetPendingPasswordC.    */
static void s_arm_pending_pass( const char * szPass )
{
   hb_cdxexSetPendingPasswordC( szPass );
}

/* Resolve the password to use for the DBF audit sink.  Order:
 *   1) s_pSinkOpts["password"] when options is a hash (Fase B hash form).
 *   2) CDXEx_Setup() general password as fallback.
 * Returns NULL when neither is set.                                     */
static const char * s_sink_password( void )
{
   if( s_pSinkOpts && HB_IS_HASH( s_pSinkOpts ) )
   {
      PHB_ITEM pPass = hb_hashGetCItemPtr( s_pSinkOpts, "password" );
      if( pPass && HB_IS_STRING( pPass ) )
      {
         const char * szPass = hb_itemGetCPtr( pPass );
         if( szPass && *szPass )
            return szPass;
      }
   }
   return hb_cdxexGetGeneralPasswordC();
}

/* Opt-in fsync for the DBF sink.  Reads s_pSinkOpts["fsync"]: when
 * the key is present and truthy the dispatcher issues hb_fileCommit
 * on the data (and memo) file after SELF_FLUSH, guaranteeing the
 * event survives a kill -9 or power loss at the cost of a
 * FlushFileBuffers per event.                                        */
static HB_BOOL s_sink_fsync( void )
{
   if( s_pSinkOpts && HB_IS_HASH( s_pSinkOpts ) )
   {
      PHB_ITEM pFs = hb_hashGetCItemPtr( s_pSinkOpts, "fsync" );
      if( pFs && HB_IS_LOGICAL( pFs ) )
         return hb_itemGetL( pFs );
   }
   return HB_FALSE;
}

/* B1: opt-in grouped flush for the DBF sink.  Reads
 * s_pSinkOpts["flush_every"]: N means SELF_FLUSH (+ opt-in fsync) runs
 * once every N events; 1 (default) preserves the historical per-event
 * flush contract.  Durability trade-off: with N > 1 a crash may lose
 * up to N-1 already-accepted events.                                   */
static HB_U32 s_sink_flush_every( void )
{
   if( s_pSinkOpts && HB_IS_HASH( s_pSinkOpts ) )
   {
      PHB_ITEM pFe = hb_hashGetCItemPtr( s_pSinkOpts, "flush_every" );
      if( pFe && HB_IS_NUMERIC( pFe ) )
      {
         HB_MAXINT n = hb_itemGetNInt( pFe );
         if( n >= 1 )
            return ( HB_U32 ) n;
      }
   }
   return 1;
}

/* Open or create the sink DBF.  Sets s_szDbfPath + s_szRotStamp and
 * caches field indexes.  Caller holds s_fInSink = TRUE.                */
/* Create a single tag on the audit CDX bag (default: sibling .cdx).    */
static HB_ERRCODE s_dbf_create_tag( AREAP pArea, const char * szTag,
                                    const char * szExpr )
{
   DBORDERCREATEINFO oci;
   PHB_ITEM          pExpr = hb_itemPutC( NULL, szExpr );
   HB_ERRCODE        rc;

   memset( &oci, 0, sizeof( oci ) );
   oci.atomBagName = szTag;
   oci.abExpr      = pExpr;
   oci.fUnique     = HB_FALSE;
   rc = SELF_ORDCREATE( pArea, &oci );
   hb_itemRelease( pExpr );
   return rc;
}

static HB_ERRCODE s_dbf_open_or_create( void )
{
   char       szPath[ HB_PATH_MAX + 16 ];
   char       szStamp[ 16 ];
   HB_BOOL    fExists;
   HB_ERRCODE rc;
   AREAP      pArea;

   s_resolve_path( szPath, sizeof( szPath ), szStamp );
   if( ! szPath[ 0 ] )
   {
      hb_errRT_BASE( EG_ARG, 2035,
         "DBFCDXEX audit DBF sink has no destination path",
         "CDXEX_AUDIT", 0 );
      return HB_FAILURE;
   }

   fExists = hb_fileExists( szPath, NULL );

   {
      const char * szPass = s_sink_password();

      if( ! fExists )
      {
         PHB_ITEM pStruct = s_dbf_build_struct();
         if( szPass && *szPass )
            s_arm_pending_pass( szPass );
         rc = hb_rddCreateTable( szPath, "DBFCDXEX", 0, CDXEX_SINK_ALIAS,
                                 HB_FALSE, NULL, 0, pStruct, NULL );
         hb_itemRelease( pStruct );
         if( rc != HB_SUCCESS )
            return HB_FAILURE;
      }

      if( szPass && *szPass )
         s_arm_pending_pass( szPass );
      rc = hb_rddOpenTable( szPath, "DBFCDXEX", 0, CDXEX_SINK_ALIAS,
                            HB_TRUE, HB_FALSE, NULL, 0, NULL, NULL );
      if( rc != HB_SUCCESS )
         return HB_FAILURE;
   }

   if( hb_rddSelectWorkAreaAlias( CDXEX_SINK_ALIAS ) != HB_SUCCESS )
      return HB_FAILURE;
   pArea = ( AREAP ) hb_rddGetCurrentWorkAreaPointer();
   if( ! pArea )
      return HB_FAILURE;

   if( s_dbf_cache_field_indexes( pArea ) != HB_SUCCESS )
   {
      s_dbf_close();
      hb_errRT_BASE( EG_CORRUPTION, 2031,
         "audit schema mismatch: expected SEQ +4, TIMESTAMP @8, "
         "TABLE C254, RECNO N10, CMD C12, FIELD C64, OLD C254, NEW C254, "
         "ID_USER C64, MACHINE C64, CARGO C254, EXTRA M10",
         szPath, 0 );
      return HB_FAILURE;
   }

   /* Fresh table: create SEQ and TIMESTAMP tags in the sibling CDX bag. */
   if( ! fExists )
   {
      if( s_dbf_create_tag( pArea, "SEQ",       "SEQ"       ) != HB_SUCCESS ||
          s_dbf_create_tag( pArea, "TIMESTAMP", "TIMESTAMP" ) != HB_SUCCESS )
      {
         s_dbf_close();
         hb_errRT_BASE( EG_CREATE, 2037,
            "DBFCDXEX audit DBF sink: cannot create SEQ/TIMESTAMP tags",
            "CDXEX_AUDIT", 0 );
         return HB_FAILURE;
      }
   }

   hb_strncpy( s_szDbfPath,  szPath,  sizeof( s_szDbfPath  ) - 1 );
   hb_strncpy( s_szRotStamp, szStamp, sizeof( s_szRotStamp ) - 1 );
   return HB_SUCCESS;
}

/* Called at the start of every DBF sink dispatch.  Ensures the sink is
 * open against the correct rotation period; reopens if the period just
 * changed or if the audit work area was closed externally (e.g. by a
 * caller doing dbCloseAll()).  Must be called with s_fInSink already
 * TRUE.                                                                */
static HB_ERRCODE s_dbf_ensure_open( void )
{
   const char * szMode   = s_sink_rotation();
   char         szStamp[ 16 ];
   int          iAliasArea = 0;
   HB_BOOL      fAliasAlive = HB_FALSE;

   s_stamp_now( szMode, szStamp, sizeof( szStamp ) );

   if( s_szDbfPath[ 0 ] != '\0' )
      fAliasAlive = ( hb_rddGetAliasNumber( CDXEX_SINK_ALIAS, &iAliasArea )
                      == HB_SUCCESS && iAliasArea > 0 );

   if( s_szDbfPath[ 0 ] != '\0' &&
       strcmp( szStamp, s_szRotStamp ) == 0 &&
       fAliasAlive )
      return HB_SUCCESS;

   if( fAliasAlive )
      s_dbf_close();
   else
   {
      s_szDbfPath[ 0 ]  = '\0';
      s_szRotStamp[ 0 ] = '\0';
   }

   return s_dbf_open_or_create();
}

/* Write a single OLD/NEW/CARGO value into its C254 inline column.
 * Serializes with the typed prefix.  Inline write is used only when
 * the serialized form fits in 254 bytes AND does not end with a space
 * (the C254 column pads with spaces on read and would otherwise lose
 * trailing content).  Otherwise a short marker "_O:<fieldname>" is
 * written to the C254 column and the full serialized payload is
 * appended to *ppExtraBuf as a length-prefixed entry
 * "<FIELDNAME>\t<N>\t<N-byte serialized>" so the payload may contain
 * arbitrary bytes (TAB, LF, NUL) without ambiguity.  Multiple entries
 * concatenate without a separator (length drives the walker).  The
 * dispatcher writes the resulting EXTRA buffer once per event, only
 * when non-empty, so events that fit avoid the memo-write cost
 * entirely (dominant case per Fase 1 histogram).                     */
static void s_dbf_put_inline( AREAP pArea, HB_USHORT uiFld,
                              PHB_ITEM pRawValue, HB_BOOL fMemo,
                              const char * szFieldName,
                              char ** ppExtraBuf, HB_SIZE * pExtraLen,
                              HB_SIZE * pExtraCap )
{
   PHB_ITEM     pSer   = s_serialize_value( pRawValue, fMemo );
   HB_SIZE      nLen   = hb_itemGetCLen( pSer );
   const char * szSer  = hb_itemGetCPtr( pSer );
   HB_BOOL      fForceOverflow = ( nLen > 0 && szSer[ nLen - 1 ] == ' ' );

   if( nLen <= 254 && ! fForceOverflow )
   {
      SELF_PUTVALUE( pArea, uiFld, pSer );
   }
   else
   {
      char      szMarker[ 80 ];
      char      szLen[ 24 ];
      int       nLenChars;
      PHB_ITEM  pMark;
      HB_SIZE   nName    = strlen( szFieldName );
      HB_SIZE   nNeeded;

      hb_snprintf( szMarker, sizeof( szMarker ), "_O:%s", szFieldName );
      pMark = hb_itemPutC( NULL, szMarker );
      SELF_PUTVALUE( pArea, uiFld, pMark );
      hb_itemRelease( pMark );

      nLenChars = hb_snprintf( szLen, sizeof( szLen ), "%lu", ( unsigned long ) nLen );

      /* <FIELD>\t<N>\t<Nbytes> */
      nNeeded = *pExtraLen + nName + 1 + ( HB_SIZE ) nLenChars + 1 + nLen;
      if( nNeeded > *pExtraCap )
      {
         HB_SIZE nCap = *pExtraCap ? *pExtraCap : 1024;
         while( nCap < nNeeded ) nCap *= 2;
         *ppExtraBuf = ( char * ) hb_xrealloc( *ppExtraBuf, nCap );
         *pExtraCap = nCap;
      }
      memcpy( *ppExtraBuf + *pExtraLen, szFieldName, nName );
      *pExtraLen += nName;
      ( *ppExtraBuf )[ ( *pExtraLen )++ ] = '\t';
      memcpy( *ppExtraBuf + *pExtraLen, szLen, nLenChars );
      *pExtraLen += ( HB_SIZE ) nLenChars;
      ( *ppExtraBuf )[ ( *pExtraLen )++ ] = '\t';
      memcpy( *ppExtraBuf + *pExtraLen, szSer, nLen );
      *pExtraLen += nLen;
   }
   hb_itemRelease( pSer );
}

static void s_dbf_put_string( AREAP pArea, HB_USHORT uiFld, const char * szVal )
{
   PHB_ITEM pIt = hb_itemPutC( NULL, szVal ? szVal : "" );
   SELF_PUTVALUE( pArea, uiFld, pIt );
   hb_itemRelease( pIt );
}

static void s_dbf_put_long( AREAP pArea, HB_USHORT uiFld, long lVal )
{
   PHB_ITEM pIt = hb_itemPutNL( NULL, lVal );
   SELF_PUTVALUE( pArea, uiFld, pIt );
   hb_itemRelease( pIt );
}

static HB_ERRCODE s_sink_dbf_dispatch( PHB_ITEM pEvent )
{
   AREAP      pArea;
   int        iPrevArea;
   HB_ERRCODE rc = HB_SUCCESS;
   HB_BOOL    fWasInSink;
   PHB_ITEM   pTbl, pCmd, pFld, pOld, pNew, pTime, pRec, pUser, pMach, pCargo;

   if( s_fInSink )
      return HB_SUCCESS;  /* anti-recursion */

   fWasInSink = s_fInSink;
   s_fInSink = HB_TRUE;

   iPrevArea = hb_rddGetCurrentWorkAreaNumber();

   {
      PROF_START( t_op );
      HB_ERRCODE rcOp = s_dbf_ensure_open();
      if( rcOp == HB_SUCCESS )
         rcOp = hb_rddSelectWorkAreaAlias( CDXEX_SINK_ALIAS );
      pArea = rcOp == HB_SUCCESS ? ( AREAP ) hb_rddGetCurrentWorkAreaPointer() : NULL;
      PROF_STOP( PROF_SINK_OPEN, t_op );
      if( rcOp != HB_SUCCESS || ! pArea )
      {
         rc = HB_FAILURE;
         goto done;
      }
   }

   {
      PROF_START( t_ap );
      HB_ERRCODE rcAp = SELF_APPEND( pArea, HB_FALSE );
      PROF_STOP( PROF_SINK_APPEND, t_ap );
      if( rcAp != HB_SUCCESS )
      {
         rc = HB_FAILURE;
         goto done;
      }
   }

   pTbl   = hb_hashGetCItemPtr( pEvent, "table"   );
   pCmd   = hb_hashGetCItemPtr( pEvent, "cmd"     );
   pFld   = hb_hashGetCItemPtr( pEvent, "field"   );
   pOld   = hb_hashGetCItemPtr( pEvent, "old"     );
   pNew   = hb_hashGetCItemPtr( pEvent, "new"     );
   pTime  = hb_hashGetCItemPtr( pEvent, "timestamp" );
   pRec   = hb_hashGetCItemPtr( pEvent, "recno"   );
   pUser  = hb_hashGetCItemPtr( pEvent, "user"    );
   pMach  = hb_hashGetCItemPtr( pEvent, "machine" );
   pCargo = hb_hashGetCItemPtr( pEvent, "cargo"   );

   {
      PHB_ITEM pMemo = hb_hashGetCItemPtr( pEvent, "is_memo" );
      HB_BOOL  fMemo = pMemo && HB_IS_LOGICAL( pMemo ) && hb_itemGetL( pMemo );
      char *   pExtraBuf = NULL;
      HB_SIZE  nExtraLen = 0, nExtraCap = 0;

      PROF_START( t_wr );
      {
         /* Desglose por evento: acumulamos ticks en dos subtotales
          * (plain vs memo) y hacemos UN solo incremento de count por
          * fase al final.  Asi count==eventos, igual que sink_write.
          * PLAIN agrupa ahora todos los campos inline (incluidos
          * OLD/NEW/CARGO C254); MEMO solo cuenta el EXTRA cuando
          * algun campo overflowa.                                      */
         HB_U64 nTicksPlain = 0, nTicksMemo = 0, t_sub;

         t_sub = s_prof_ticks();
         if( pTime && ( HB_IS_TIMESTAMP( pTime ) || HB_IS_DATE( pTime ) ) )
            SELF_PUTVALUE( pArea, s_nFldTime, pTime );
         s_dbf_put_string( pArea, s_nFldTable, pTbl ? hb_itemGetCPtr( pTbl ) : "" );
         s_dbf_put_long(   pArea, s_nFldRecno, pRec ? hb_itemGetNL( pRec ) : 0 );
         s_dbf_put_string( pArea, s_nFldCmd,   pCmd ? hb_itemGetCPtr( pCmd ) : "" );
         s_dbf_put_string( pArea, s_nFldField, pFld ? hb_itemGetCPtr( pFld ) : "" );

         s_dbf_put_inline( pArea, s_nFldOld, pOld, fMemo, "OLD",
                           &pExtraBuf, &nExtraLen, &nExtraCap );
         s_dbf_put_inline( pArea, s_nFldNew, pNew, fMemo, "NEW",
                           &pExtraBuf, &nExtraLen, &nExtraCap );

         s_dbf_put_string( pArea, s_nFldUser, pUser ? hb_itemGetCPtr( pUser ) : "" );
         s_dbf_put_string( pArea, s_nFldMach, pMach ? hb_itemGetCPtr( pMach ) : "" );

         s_dbf_put_inline( pArea, s_nFldCargo, pCargo, HB_FALSE, "CARGO",
                           &pExtraBuf, &nExtraLen, &nExtraCap );
         nTicksPlain += s_prof_ticks() - t_sub;

         if( nExtraLen > 0 )
         {
            PHB_ITEM pExt;
            t_sub = s_prof_ticks();
            pExt = hb_itemPutCL( NULL, pExtraBuf, nExtraLen );
            SELF_PUTVALUE( pArea, s_nFldExtra, pExt );
            hb_itemRelease( pExt );
            nTicksMemo += s_prof_ticks() - t_sub;
         }

         s_profAcc  [ PROF_SINK_WRITE_PLAIN ] += nTicksPlain;
         s_profCount[ PROF_SINK_WRITE_PLAIN ] += 1;
         s_profAcc  [ PROF_SINK_WRITE_MEMO  ] += nTicksMemo;
         s_profCount[ PROF_SINK_WRITE_MEMO  ] += 1;
      }
      PROF_STOP( PROF_SINK_WRITE, t_wr );

      if( pExtraBuf )
         hb_xfree( pExtraBuf );
   }

   {
      PROF_START( t_fl );
      SELF_GOCOLD( pArea );

      /* B1: SELF_FLUSH (+ opt-in fsync) runs once every flush_every
       * events.  Default N=1 preserves the historical per-event flush.
       * On failure the pending counter is kept > 0 so the next emit
       * (or close) retries the flush; the dispatcher still returns
       * HB_FAILURE and the sticky error logic marks the engine broken. */
      s_nFlushPending++;
      if( s_nFlushPending >= s_sink_flush_every() )
      {
         HB_ERRCODE rcFl = SELF_FLUSH( pArea );
         if( rcFl != HB_SUCCESS )
         {
            PROF_STOP( PROF_SINK_FLUSH, t_fl );
            rc = HB_FAILURE;
            goto done;
         }
         /* §1.4: opt-in hard commit.  SELF_FLUSH only drains Harbour's
          * own buffers; on Windows the OS cache still holds the write
          * until FlushFileBuffers is invoked.  When the caller passed
          * { "fsync" => .T. } in hOpts the dispatcher issues
          * hb_fileCommit so audit.dbf survives kill -9 / power loss.   */
         if( s_sink_fsync() )
         {
            DBFAREAP pDbfArea = ( DBFAREAP ) pArea;
            if( pDbfArea->pDataFile )
               hb_fileCommit( pDbfArea->pDataFile );
            if( pDbfArea->fHasMemo && pDbfArea->pMemoFile )
               hb_fileCommit( pDbfArea->pMemoFile );
         }
         s_nFlushPending = 0;
      }

      /* Sprint 7: release the per-record lock that SELF_APPEND placed on the
       * new row.  Passing NULL unlocks all held record locks on this area; we
       * only ever lock the row we just appended so this never affects another
       * writer.  Without this the sink accumulates RLocks for every event in
       * the session.                                                        */
      SELF_UNLOCK( pArea, NULL );
      PROF_STOP( PROF_SINK_FLUSH, t_fl );
   }

done:
   if( iPrevArea > 0 )
      hb_rddSelectWorkAreaNumber( iPrevArea );
   s_fInSink = fWasInSink;
   return rc;
}

/* ---------- Sprint 3: FILE sink -------------------------------------- */

static void s_file_close( void )
{
   if( s_pFileHandle )
   {
      hb_fileClose( s_pFileHandle );
      s_pFileHandle = NULL;
   }
   s_szDbfPath[ 0 ]  = '\0';
   s_szRotStamp[ 0 ] = '\0';
}

static HB_ERRCODE s_file_ensure_open( void )
{
   const char * szMode = s_sink_rotation();
   char         szPath[ HB_PATH_MAX + 16 ];
   char         szStamp[ 16 ];

   s_stamp_now( szMode, szStamp, sizeof( szStamp ) );

   if( s_pFileHandle &&
       strcmp( szStamp, s_szRotStamp ) == 0 )
      return HB_SUCCESS;

   if( s_pFileHandle )
      s_file_close();

   s_resolve_path( szPath, sizeof( szPath ), szStamp );
   if( ! szPath[ 0 ] )
      return HB_FAILURE;

   s_pFileHandle = hb_fileExtOpen( szPath, NULL,
      FO_READWRITE | FO_DENYNONE | FXO_APPEND | FXO_SHARELOCK,
      NULL, NULL );
   if( ! s_pFileHandle )
      return HB_FAILURE;

   hb_fileSeek( s_pFileHandle, 0, FS_END );
   hb_strncpy( s_szDbfPath,  szPath,  sizeof( s_szDbfPath  ) - 1 );
   hb_strncpy( s_szRotStamp, szStamp, sizeof( s_szRotStamp ) - 1 );
   return HB_SUCCESS;
}

/* Append a single field (already serialized) with a trailing TAB or LF.
 * The field text is escaped first.                                     */
static void s_file_write_field( PHB_ITEM pSer, char cSep )
{
   const char * szRaw = pSer ? hb_itemGetCPtr( pSer ) : "";
   HB_SIZE      nRaw  = pSer ? hb_itemGetCLen( pSer ) : 0;
   char *       pEsc  = s_tsv_escape( szRaw, nRaw );
   HB_SIZE      nEsc  = strlen( pEsc );

   if( nEsc > 0 )
      hb_fileWrite( s_pFileHandle, pEsc, nEsc, -1 );
   hb_fileWrite( s_pFileHandle, &cSep, 1, -1 );
   hb_xfree( pEsc );
}

static HB_ERRCODE s_sink_file_dispatch( PHB_ITEM pEvent )
{
   HB_BOOL    fWasInSink;
   PHB_ITEM   pTbl, pCmd, pFld, pOld, pNew, pTime, pRec, pUser, pMach, pCargo;
   PHB_ITEM   pSer;
   char       szBuf[ 48 ];

   if( s_fInSink )
      return HB_SUCCESS;

   fWasInSink = s_fInSink;
   s_fInSink = HB_TRUE;

   if( s_file_ensure_open() != HB_SUCCESS )
   {
      s_fInSink = fWasInSink;
      return HB_FAILURE;
   }

   pTbl   = hb_hashGetCItemPtr( pEvent, "table"   );
   pCmd   = hb_hashGetCItemPtr( pEvent, "cmd"     );
   pFld   = hb_hashGetCItemPtr( pEvent, "field"   );
   pOld   = hb_hashGetCItemPtr( pEvent, "old"     );
   pNew   = hb_hashGetCItemPtr( pEvent, "new"     );
   pTime  = hb_hashGetCItemPtr( pEvent, "timestamp" );
   pRec   = hb_hashGetCItemPtr( pEvent, "recno"   );
   pUser  = hb_hashGetCItemPtr( pEvent, "user"    );
   pMach  = hb_hashGetCItemPtr( pEvent, "machine" );
   pCargo = hb_hashGetCItemPtr( pEvent, "cargo"   );

   /* timestamp */
   if( pTime && HB_IS_TIMESTAMP( pTime ) )
   {
      long lJ = 0, lM = 0;
      hb_itemGetTDT( pTime, &lJ, &lM );
      hb_timeStampStrRawPut( szBuf, lJ, lM );
      szBuf[ 17 ] = '\0';
      hb_fileWrite( s_pFileHandle, szBuf, 17, -1 );
   }
   hb_fileWrite( s_pFileHandle, "\t", 1, -1 );

   pSer = hb_itemPutC( NULL, pTbl ? hb_itemGetCPtr( pTbl ) : "" );
   s_file_write_field( pSer, '\t' );
   hb_itemRelease( pSer );

   hb_snprintf( szBuf, sizeof( szBuf ), "%ld",
                ( long )( pRec ? hb_itemGetNL( pRec ) : 0 ) );
   hb_fileWrite( s_pFileHandle, szBuf, strlen( szBuf ), -1 );
   hb_fileWrite( s_pFileHandle, "\t", 1, -1 );

   pSer = hb_itemPutC( NULL, pCmd ? hb_itemGetCPtr( pCmd ) : "" );
   s_file_write_field( pSer, '\t' );
   hb_itemRelease( pSer );

   pSer = hb_itemPutC( NULL, pFld ? hb_itemGetCPtr( pFld ) : "" );
   s_file_write_field( pSer, '\t' );
   hb_itemRelease( pSer );

   {
      PHB_ITEM pMemo = hb_hashGetCItemPtr( pEvent, "is_memo" );
      HB_BOOL  fMemo = pMemo && HB_IS_LOGICAL( pMemo ) && hb_itemGetL( pMemo );

      pSer = s_serialize_value( pOld, fMemo );
      s_file_write_field( pSer, '\t' );
      hb_itemRelease( pSer );

      pSer = s_serialize_value( pNew, fMemo );
      s_file_write_field( pSer, '\t' );
      hb_itemRelease( pSer );

      pSer = hb_itemPutC( NULL, pUser ? hb_itemGetCPtr( pUser ) : "" );
      s_file_write_field( pSer, '\t' );
      hb_itemRelease( pSer );

      pSer = hb_itemPutC( NULL, pMach ? hb_itemGetCPtr( pMach ) : "" );
      s_file_write_field( pSer, '\t' );
      hb_itemRelease( pSer );

      pSer = s_serialize_value( pCargo, HB_FALSE );
      s_file_write_field( pSer, '\n' );
      hb_itemRelease( pSer );
   }

   hb_fileCommit( s_pFileHandle );

   s_fInSink = fWasInSink;
   return HB_SUCCESS;
}

/* ---------- Trigger evaluation + dispatch ----------------------------- */

static HB_ERRCODE s_sink_user_dispatch( PHB_ITEM pEvent )
{
   PHB_ITEM pRet = NULL;
   HB_BOOL  fOk;

   if( ! s_pSinkDest ||
       ! ( HB_IS_BLOCK( s_pSinkDest ) || HB_IS_EVALITEM( s_pSinkDest ) ) )
      return HB_FAILURE;

   fOk = s_eval_user_block( s_pSinkDest, pEvent, HB_FALSE, &pRet );
   if( pRet )
      hb_itemRelease( pRet );
   return fOk ? HB_SUCCESS : HB_FAILURE;
}

static HB_ERRCODE s_sink_dispatch( PHB_ITEM pEvent )
{
   switch( s_eSink )
   {
      case CDXEX_SINK_USER:
         return s_sink_user_dispatch( pEvent );
      case CDXEX_SINK_DBF:
         return s_sink_dbf_dispatch( pEvent );
      case CDXEX_SINK_FILE:
         return s_sink_file_dispatch( pEvent );
      case CDXEX_SINK_NONE:
      default:
         return HB_SUCCESS;  /* nothing to do */
   }
}

/* Decide whether a given command needs a trigger that fires or is
 * unconditional on a registered table.  Rule (plan option A):
 *   - Structural commands always emit for any registered table.
 *   - PUTVALUE always emits if the table has at least one trigger that
 *     is either NIL (= audit everything) or whose block returns .T. for
 *     this event.
 *   - GETVALUE additionally requires that a matching trigger has
 *     lRead==.T.                                                        */
static HB_BOOL s_cmd_is_structural( const char * szCmd )
{
   int id = cdxex_audit_cmd_from_name( szCmd );
   switch( id )
   {
      case CDXEX_CMD_CREATE:
      case CDXEX_CMD_OPEN:
      case CDXEX_CMD_OPEN_DENIED:
      case CDXEX_CMD_CLOSE:
      case CDXEX_CMD_APPEND:
      case CDXEX_CMD_DELETE:
      case CDXEX_CMD_RECALL:
      case CDXEX_CMD_ZAP:
      case CDXEX_CMD_PACK:
         return HB_TRUE;
      default:
         return HB_FALSE;
   }
}

/* Entry point.  pEvent must already have at least 'table' and 'cmd'.
 * This function:
 *   1. fills user/machine/cargo from session,
 *   2. matches registered triggers,
 *   3. if command is structural -> emit once (no block eval),
 *      else                     -> OR of blocks (NIL = always TRUE for PUTVALUE;
 *                                  for GETVALUE, lRead must be TRUE first),
 *   4. dispatches to the sink exactly once if any trigger matched.      */
static HB_ERRCODE s_audit_dispatch( PHB_ITEM pEvent,
                                    HB_DBF_SESSION_HOOK pSessHook )
{
   PHB_ITEM pTblIt;
   PHB_ITEM pCmdIt;
   const char * szTablePath;
   const char * szCmd;
   char szNorm[ HB_PATH_MAX + 16 ];
   PHB_ITEM pMatches;
   HB_SIZE  n, i;
   HB_BOOL  fFire = HB_FALSE;
   HB_BOOL  fIsRead;
   HB_ERRCODE rc = HB_SUCCESS;

   if( s_eSink == CDXEX_SINK_NONE )
      return HB_SUCCESS;

   pTblIt = hb_hashGetCItemPtr( pEvent, "table" );
   pCmdIt = hb_hashGetCItemPtr( pEvent, "cmd" );
   if( ! pTblIt || ! HB_IS_STRING( pTblIt ) ||
       ! pCmdIt || ! HB_IS_STRING( pCmdIt ) )
      return HB_SUCCESS;

   szTablePath = hb_itemGetCPtr( pTblIt );
   szCmd       = hb_itemGetCPtr( pCmdIt );

   {
      PROF_START( t_id );
      s_normalize_identity( szTablePath, szNorm, sizeof( szNorm ) );
      PROF_STOP( PROF_IDENTITY, t_id );
   }

   {
      PROF_START( t_tr );
      pMatches = s_triggers_for( szNorm );
      n = hb_arrayLen( pMatches );
      PROF_STOP( PROF_TRIGGER, t_tr );
   }
   if( n == 0 )
   {
      hb_itemRelease( pMatches );
      return HB_SUCCESS;   /* no registration for this table */
   }

   fIsRead = cdxex_audit_cmd_from_name( szCmd ) == CDXEX_CMD_GETVALUE;

   /* Sprint 8 Fase A: resolve session (user/machine/cargo) BEFORE the
    * trigger loop so the trigger sees them.  Failure of the dynamic
    * AuditUser block aborts the whole dispatch.                          */
   {
      PROF_START( t_se );
      HB_ERRCODE rcSess = s_event_fill_session( pEvent, pSessHook );
      PROF_STOP( PROF_SESSION, t_se );
      if( rcSess != HB_SUCCESS )
      {
         hb_itemRelease( pMatches );
         return HB_FAILURE;
      }
   }

   if( s_cmd_is_structural( szCmd ) )
   {
      fFire = HB_TRUE;   /* option A: always emit, no block */
   }
   else
   {
      for( i = 1; i <= n; ++i )
      {
         PHB_ITEM pEntry = hb_arrayGetItemPtr( pMatches, i );
         PHB_ITEM pBlock = hb_hashGetCItemPtr( pEntry, "block" );
         PHB_ITEM pRead  = hb_hashGetCItemPtr( pEntry, "lRead" );
         HB_BOOL  fReg_read = pRead && HB_IS_LOGICAL( pRead ) && hb_itemGetL( pRead );

         if( fIsRead && ! fReg_read )
            continue;

         if( ! pBlock || ! ( HB_IS_BLOCK( pBlock ) || HB_IS_EVALITEM( pBlock ) ) )
         {
            /* NIL block = audit everything (for GETVALUE only if lRead was set) */
            if( ! fIsRead || fReg_read )
            {
               fFire = HB_TRUE;
               break;
            }
         }
         else
         {
            PHB_ITEM pRet = NULL;
            HB_BOOL  fEvalOk;
            HB_BOOL  fFireNow;
            {
               PROF_START( t_fi );
               fEvalOk = s_eval_user_block( pBlock, pEvent, HB_TRUE, &pRet );
               PROF_STOP( PROF_FILTER, t_fi );
            }
            fFireNow = fEvalOk && pRet && HB_IS_LOGICAL( pRet ) &&
                       hb_itemGetL( pRet );
            if( pRet )
               hb_itemRelease( pRet );
            if( ! fEvalOk )
            {
               /* User block failed: broken flag already set; abort dispatch
                * so emit_c returns HB_FAILURE and the RDD marks the area. */
               hb_itemRelease( pMatches );
               return HB_FAILURE;
            }
            if( fFireNow )
            {
               fFire = HB_TRUE;
               break;
            }
         }
      }
   }

   hb_itemRelease( pMatches );

   if( fFire )
      rc = s_sink_dispatch( pEvent );

   return rc;
}

/* ---------- Public C-level API (called from the RDD hooks) ------------ */

void cdxex_audit_resolve_for( const char * szTablePath,
                              HB_BOOL * pfAudited,
                              HB_BOOL * pfReadAudited )
{
   char szNorm[ HB_PATH_MAX + 16 ];
   PHB_ITEM pMatches;
   HB_SIZE  n, i;
   HB_BOOL  fAud = HB_FALSE, fRead = HB_FALSE;

   if( s_fInSink || s_fInUserBlock || ! s_fInit || ! s_pTriggers ||
       ! szTablePath || ! *szTablePath )
   {
      if( pfAudited )     *pfAudited     = HB_FALSE;
      if( pfReadAudited ) *pfReadAudited = HB_FALSE;
      return;
   }

   s_normalize_identity( szTablePath, szNorm, sizeof( szNorm ) );

   /* Anti-recursion by path: never audit the sink's own destination.      */
   if( s_szDbfPath[ 0 ] != '\0' )
   {
      char szSinkNorm[ HB_PATH_MAX + 16 ];
      s_normalize_identity( s_szDbfPath, szSinkNorm, sizeof( szSinkNorm ) );
      if( strcmp( szNorm, szSinkNorm ) == 0 )
      {
         if( pfAudited )     *pfAudited     = HB_FALSE;
         if( pfReadAudited ) *pfReadAudited = HB_FALSE;
         return;
      }
   }
   pMatches = s_triggers_for( szNorm );
   n = hb_arrayLen( pMatches );

   if( n > 0 )
   {
      fAud = HB_TRUE;
      for( i = 1; i <= n; ++i )
      {
         PHB_ITEM pE   = hb_arrayGetItemPtr( pMatches, i );
         PHB_ITEM pR   = pE ? hb_hashGetCItemPtr( pE, "lRead" ) : NULL;
         if( pR && HB_IS_LOGICAL( pR ) && hb_itemGetL( pR ) )
         {
            fRead = HB_TRUE;
            break;
         }
      }
   }
   hb_itemRelease( pMatches );

   if( pfAudited )     *pfAudited     = fAud;
   if( pfReadAudited ) *pfReadAudited = fRead;
}

/* Sprint 8 Fase D.2: launch a Harbour runtime error carrying the last
 * user-codeblock error description, so the application sees the real
 * reason instead of a generic HB_FAILURE.  Safe to call with an empty
 * cache; falls back to a generic message.                              */
static void s_launch_user_error( const char * szOperation )
{
   const char * szMsg = s_szLastUserError[ 0 ] ? s_szLastUserError
                                               : "audit codeblock failed";
   char szBuf[ 320 ];
   hb_snprintf( szBuf, sizeof( szBuf ), "audit codeblock: %s", szMsg );
   hb_errRT_BASE( EG_WRITE, 2040, szBuf,
                  szOperation ? szOperation : "CDXEX_AUDIT", 0 );
}

HB_ERRCODE cdxex_audit_emit_c( const char * szTablePath,
                               CDXEX_CMD cmd,
                               const char * szField,
                               PHB_ITEM pOld,
                               PHB_ITEM pNew,
                               PHB_ITEM pExtras,
                               HB_DBF_SESSION_HOOK pSessHook )
{
   PHB_ITEM   pEvent;
   HB_ERRCODE rc;
   PROF_START( t_total );

   if( s_eSink == CDXEX_SINK_NONE || ! s_fInit || s_fInSink || s_fInUserBlock )
      return HB_SUCCESS;

   /* Sprint 6: engine-wide broken flag.  Any prior user codeblock failure
    * blocks every subsequent audited write until CDXEx_InitAudit() runs. */
   if( s_fUserBroken )
   {
      s_launch_user_error( cdxex_audit_cmd_name( cmd ) );
      return HB_FAILURE;
   }

   {
      PROF_START( t_hb );
      pEvent = s_event_new( szTablePath ? szTablePath : "",
                            cdxex_audit_cmd_name( cmd ) );

      if( szField && *szField )
         s_event_set_owned( pEvent, "field", hb_itemPutC( NULL, szField ) );

      if( pOld )
         s_event_set( pEvent, "old", pOld );
      if( pNew )
      {
         s_event_set( pEvent, "new", pNew );
         /* Sprint 8 Fase A.3: 'value' is the generic alias used by both
          * GETVALUE (read value) and PUTVALUE (new value).                */
         if( cmd == CDXEX_CMD_GETVALUE || cmd == CDXEX_CMD_PUTVALUE )
            s_event_set( pEvent, "value", pNew );
      }

      if( pExtras && HB_IS_HASH( pExtras ) )
      {
         HB_SIZE n = hb_hashLen( pExtras );
         HB_SIZE i;
         for( i = 1; i <= n; ++i )
         {
            PHB_ITEM pK = hb_hashGetKeyAt( pExtras, i );
            PHB_ITEM pV = hb_hashGetValueAt( pExtras, i );
            if( pK && pV && HB_IS_STRING( pK ) )
               s_event_set( pEvent, hb_itemGetCPtr( pK ), pV );
         }
      }
      PROF_STOP( PROF_HASH_BUILD, t_hb );
   }

   rc = s_audit_dispatch( pEvent, pSessHook );
   hb_itemRelease( pEvent );
   PROF_STOP( PROF_TOTAL, t_total );
   /* Sprint 8 Fase D.2: surface codeblock reason for audit-triggered
    * failures so the caller sees why the write/read was refused.        */
   if( rc != HB_SUCCESS && s_fUserBroken )
      s_launch_user_error( cdxex_audit_cmd_name( cmd ) );
   return rc;
}

/* ---------- HB_FUNC: CDXEx_InitAudit ---------------------------------- */
/*
 * CDXEx_InitAudit()                                 -> .T.
 * CDXEx_InitAudit( .T. )                            -> .T.
 * CDXEx_InitAudit( .F. )                            -> .T.
 * CDXEx_InitAudit( 'DBF',  cPath [, cPassword | hOpts ] )  -> .T.
 * CDXEx_InitAudit( 'FILE', cPath [, hOpts ] )              -> .T.
 * CDXEx_InitAudit( 'USER', bBlock )                        -> .T.
 */
/* Allowed keys for hOpts across sinks.  DBF consumes "password",
 * "fsync", "rotate" and "flush_every"; FILE only consumes "rotate";
 * USER takes no hOpts.  Keep this table in sync with the consumers in
 * s_sink_password / s_sink_fsync / s_sink_rotation / s_sink_flush_every. */
static HB_BOOL s_init_validate_opts( PHB_ITEM pOpts, HB_BOOL fIsDbf,
                                     HB_BOOL fIsFile )
{
   HB_SIZE nLen, i;

   if( ! pOpts || ! HB_IS_HASH( pOpts ) )
      return HB_TRUE;

   nLen = hb_hashLen( pOpts );
   for( i = 1; i <= nLen; ++i )
   {
      PHB_ITEM     pKey  = hb_hashGetKeyAt(   pOpts, i );
      PHB_ITEM     pVal  = hb_hashGetValueAt( pOpts, i );
      const char * szKey = pKey ? hb_itemGetCPtr( pKey ) : NULL;

      if( ! szKey || ! *szKey )
      {
         hb_errRT_BASE( EG_ARG, 2031,
            "CDXEx_InitAudit: hOpts contains an invalid (non-string / "
            "empty) key",
            "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
         return HB_FALSE;
      }

      if( strcmp( szKey, "password" ) == 0 )
      {
         if( ! fIsDbf )
         {
            hb_errRT_BASE( EG_ARG, 2031,
               "CDXEx_InitAudit: hOpts[\"password\"] only applies to the "
               "DBF sink",
               "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
            return HB_FALSE;
         }
         if( ! pVal || ! HB_IS_STRING( pVal ) ||
             ! *hb_itemGetCPtr( pVal ) )
         {
            hb_errRT_BASE( EG_ARG, 2031,
               "CDXEx_InitAudit: hOpts[\"password\"] must be a non-empty "
               "string",
               "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
            return HB_FALSE;
         }
      }
      else if( strcmp( szKey, "fsync" ) == 0 )
      {
         if( ! fIsDbf )
         {
            hb_errRT_BASE( EG_ARG, 2031,
               "CDXEx_InitAudit: hOpts[\"fsync\"] only applies to the DBF "
               "sink",
               "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
            return HB_FALSE;
         }
         if( ! pVal || ! HB_IS_LOGICAL( pVal ) )
         {
            hb_errRT_BASE( EG_ARG, 2031,
               "CDXEx_InitAudit: hOpts[\"fsync\"] must be a logical",
               "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
            return HB_FALSE;
         }
      }
      else if( strcmp( szKey, "flush_every" ) == 0 )
      {
         HB_MAXINT n;
         double    d;
         if( ! fIsDbf )
         {
            hb_errRT_BASE( EG_ARG, 2031,
               "CDXEx_InitAudit: hOpts[\"flush_every\"] only applies to "
               "the DBF sink",
               "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
            return HB_FALSE;
         }
         if( ! pVal || ! HB_IS_NUMERIC( pVal ) )
         {
            hb_errRT_BASE( EG_ARG, 2031,
               "CDXEx_InitAudit: hOpts[\"flush_every\"] must be an "
               "integer >= 1",
               "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
            return HB_FALSE;
         }
         d = hb_itemGetND( pVal );
         n = hb_itemGetNInt( pVal );
         if( d != ( double ) n || n < 1 )
         {
            hb_errRT_BASE( EG_ARG, 2031,
               "CDXEx_InitAudit: hOpts[\"flush_every\"] must be an "
               "integer >= 1",
               "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
            return HB_FALSE;
         }
      }
      else if( strcmp( szKey, "rotate" ) == 0 )
      {
         const char * szMode;
         if( ! fIsDbf && ! fIsFile )
         {
            hb_errRT_BASE( EG_ARG, 2031,
               "CDXEx_InitAudit: hOpts[\"rotate\"] only applies to DBF and "
               "FILE sinks",
               "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
            return HB_FALSE;
         }
         if( ! pVal || ! HB_IS_STRING( pVal ) )
         {
            hb_errRT_BASE( EG_ARG, 2031,
               "CDXEx_InitAudit: hOpts[\"rotate\"] must be a string "
               "(\"MONTH\", \"YEAR\" or \"NONE\")",
               "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
            return HB_FALSE;
         }
         szMode = hb_itemGetCPtr( pVal );
         if( hb_stricmp( szMode, "MONTH" ) != 0 &&
             hb_stricmp( szMode, "YEAR"  ) != 0 &&
             hb_stricmp( szMode, "NONE"  ) != 0 )
         {
            hb_errRT_BASE( EG_ARG, 2031,
               "CDXEx_InitAudit: hOpts[\"rotate\"] must be \"MONTH\", "
               "\"YEAR\" or \"NONE\"",
               "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
            return HB_FALSE;
         }
      }
      else
      {
         char szMsg[ 160 ];
         hb_snprintf( szMsg, sizeof( szMsg ),
            "CDXEx_InitAudit: hOpts contains unknown key \"%.60s\" "
            "(valid: \"password\", \"fsync\", \"rotate\", "
            "\"flush_every\")", szKey );
         hb_errRT_BASE( EG_ARG, 2031, szMsg,
            "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
         return HB_FALSE;
      }
   }
   return HB_TRUE;
}

HB_FUNC( CDXEX_INITAUDIT )
{
   int      nArgs = hb_pcount();
   PHB_ITEM p1    = hb_param( 1, HB_IT_ANY );
   PHB_ITEM p2    = hb_param( 2, HB_IT_ANY );
   PHB_ITEM p3    = hb_param( 3, HB_IT_ANY );
   HB_BOOL  fDefaultDbf = HB_FALSE;
   HB_BOOL  fDbfMode    = HB_FALSE;

   s_audit_init_once();
   s_audit_atquit_register();

   /* --- Shape A: no args or .T. -> default DBF on "audit.dbf".            */
   if( nArgs == 0 || ( nArgs == 1 && p1 && HB_IS_LOGICAL( p1 ) && hb_itemGetL( p1 ) ) )
   {
      fDefaultDbf = HB_TRUE;
      fDbfMode    = HB_TRUE;
   }

   /* --- Shape B: .F. -> deactivate, keep triggers */
   if( ! fDefaultDbf && nArgs == 1 && p1 && HB_IS_LOGICAL( p1 ) && ! hb_itemGetL( p1 ) )
   {
      /* Sticky state lift happens here, on the validated .F. path.         */
      hb_cdxexClearAuditSinkErrorAll();
      s_fUserBroken = HB_FALSE;
      s_szLastUserError[ 0 ] = '\0';

      s_fInSink = HB_TRUE;
      s_dbf_close();
      s_file_close();
      s_fInSink = HB_FALSE;
      s_eSink = CDXEX_SINK_NONE;
      s_release( &s_pSinkDest );
      s_release( &s_pSinkOpts );
      hb_retl( HB_TRUE );
      return;
   }

   if( fDefaultDbf )
   {
      /* Default path accepts no options -> no validation needed.  Lift
       * sticky state now that we know the call is well-formed.             */
      hb_cdxexClearAuditSinkErrorAll();
      s_fUserBroken = HB_FALSE;
      s_szLastUserError[ 0 ] = '\0';

      /* Swap the previous sink before adopting the default.  Covers the
       * "DBF already open, caller resets to defaults" case.               */
      s_fInSink = HB_TRUE;
      s_dbf_close();
      s_file_close();
      s_fInSink = HB_FALSE;

      s_eSink = CDXEX_SINK_DBF;
      {
         PHB_ITEM pDest = hb_itemPutC( NULL, "audit.dbf" );
         s_setItem( &s_pSinkDest, pDest );
         hb_itemRelease( pDest );
      }
      s_release( &s_pSinkOpts );
      /* fall through to eager open block */
   }
   /* --- Shape C: explicit mode + destination */
   else if( p1 && HB_IS_STRING( p1 ) )
   {
      const char * szMode = hb_itemGetCPtr( p1 );

      if( hb_stricmp( szMode, "USER" ) == 0 )
      {
         if( ! p2 || ! ( HB_IS_BLOCK( p2 ) || HB_IS_EVALITEM( p2 ) ) )
         {
            hb_errRT_BASE( EG_ARG, 2031,
               "CDXEx_InitAudit( 'USER', ... ) requires a codeblock as the "
               "second argument",
               "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
            return;
         }
         if( p3 && ! HB_IS_NIL( p3 ) )
         {
            hb_errRT_BASE( EG_ARG, 2031,
               "CDXEx_InitAudit( 'USER', ... ) takes no third argument "
               "(the USER sink has no options)",
               "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
            return;
         }

         /* Validated: lift sticky state and switch sink.                  */
         hb_cdxexClearAuditSinkErrorAll();
         s_fUserBroken = HB_FALSE;
         s_szLastUserError[ 0 ] = '\0';

         /* Release any previous DBF/FILE sink before switching to USER.    */
         s_fInSink = HB_TRUE;
         s_dbf_close();
         s_file_close();
         s_fInSink = HB_FALSE;

         s_eSink = CDXEX_SINK_USER;
         s_setItem( &s_pSinkDest, p2 );
         s_release( &s_pSinkOpts );
         hb_retl( HB_TRUE );
         return;
      }

      if( hb_stricmp( szMode, "DBF" ) == 0 || hb_stricmp( szMode, "FILE" ) == 0 )
      {
         HB_BOOL  fIsDbf  = ( hb_stricmp( szMode, "DBF"  ) == 0 );
         HB_BOOL  fIsFile = ( hb_stricmp( szMode, "FILE" ) == 0 );

         if( ! p2 || ! HB_IS_STRING( p2 ) || ! *hb_itemGetCPtr( p2 ) )
         {
            hb_errRT_BASE( EG_ARG, 2031,
               "CDXEx_InitAudit( <DBF|FILE>, cPath, ... ) requires a non-empty "
               "destination path",
               "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
            return;
         }

         /* Normalize p3.
          *   NIL      -> no options (fallback to CDXEx_Setup general key).
          *   STRING   -> DBF only: wrap into { "password" => p3 } (non-empty).
          *   HASH     -> validate contents.
          *   anything else -> hard error.                                   */
         if( p3 && ! HB_IS_NIL( p3 ) )
         {
            if( HB_IS_STRING( p3 ) )
            {
               if( ! fIsDbf )
               {
                  hb_errRT_BASE( EG_ARG, 2031,
                     "CDXEx_InitAudit: password-as-string is only accepted "
                     "for the DBF sink; the FILE sink has no password",
                     "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
                  return;
               }
               if( ! *hb_itemGetCPtr( p3 ) )
               {
                  hb_errRT_BASE( EG_ARG, 2031,
                     "CDXEx_InitAudit: password string must be non-empty",
                     "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
                  return;
               }
            }
            else if( HB_IS_HASH( p3 ) )
            {
               if( ! s_init_validate_opts( p3, fIsDbf, fIsFile ) )
                  return;   /* error already raised */
            }
            else
            {
               hb_errRT_BASE( EG_ARG, 2031,
                  "CDXEx_InitAudit: options must be NIL, a non-empty "
                  "password string (DBF only) or a hash",
                  "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
               return;
            }
         }

         /* Validated: lift sticky state and switch sink.                  */
         hb_cdxexClearAuditSinkErrorAll();
         s_fUserBroken = HB_FALSE;
         s_szLastUserError[ 0 ] = '\0';

         if( p3 && ! HB_IS_NIL( p3 ) )
         {
            if( HB_IS_STRING( p3 ) )
            {
               PHB_ITEM pOpts = hb_hashNew( NULL );
               PHB_ITEM pKey  = hb_itemPutC( NULL, "password" );
               hb_hashAdd( pOpts, pKey, p3 );
               hb_itemRelease( pKey );
               s_setItem( &s_pSinkOpts, pOpts );
               hb_itemRelease( pOpts );
            }
            else /* HB_IS_HASH */
               s_setItem( &s_pSinkOpts, p3 );
         }
         else
            s_release( &s_pSinkOpts );

         /* Release the previous sink before adopting the new one.          */
         s_fInSink = HB_TRUE;
         s_dbf_close();
         s_file_close();
         s_fInSink = HB_FALSE;

         s_eSink = fIsDbf ? CDXEX_SINK_DBF : CDXEX_SINK_FILE;
         s_setItem( &s_pSinkDest, p2 );

         if( fIsDbf )
         {
            fDbfMode = HB_TRUE;
            /* fall through to eager open block */
         }
         else
         {
            /* FILE sink stays lazy: handle is opened on first event.       */
            hb_retl( HB_TRUE );
            return;
         }
      }
      else
      {
         hb_errRT_BASE( EG_ARG, 2031,
            "CDXEx_InitAudit: unknown mode (expected 'DBF', 'FILE' or 'USER')",
            "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
         return;
      }
   }
   else
   {
      /* Falls through to the catch-all error below.                        */
   }

   if( fDbfMode )
   {
      /* Sprint 7 Fase C.1: open the audit DBF now so configuration errors
       * (missing directory, wrong password, schema mismatch) surface here
       * rather than on the first audited write.                           */
      HB_ERRCODE rc;

      s_fInSink = HB_TRUE;
      rc = s_dbf_open_or_create();
      s_fInSink = HB_FALSE;

      if( rc != HB_SUCCESS )
      {
         /* Roll back: do not leave the caller with a configured-but-broken
          * sink.  s_dbf_open_or_create already raised the concrete error
          * (schema mismatch, create/open failure, ...).                   */
         s_fInSink = HB_TRUE;
         s_dbf_close();
         s_fInSink = HB_FALSE;
         s_eSink = CDXEX_SINK_NONE;
         s_release( &s_pSinkDest );
         s_release( &s_pSinkOpts );
         return;
      }

      hb_retl( HB_TRUE );
      return;
   }

   hb_errRT_BASE( EG_ARG, 2031,
      "CDXEx_InitAudit: invalid arguments",
      "CDXEx_InitAudit", HB_ERR_ARGS_BASEPARAMS );
}

/* ---------- HB_FUNC: CDXEx_Audit -------------------------------------- */
/*
 * CDXEx_Audit( cTable )                       -> .T.   (audit all writes)
 * CDXEx_Audit( cTable, bBlock [, lRead] )     -> .T.
 * CDXEx_Audit( cTable, NIL )                  -> .T.   (unregister all)
 */
HB_FUNC( CDXEX_AUDIT )
{
   int      nArgs = hb_pcount();
   PHB_ITEM p1    = hb_param( 1, HB_IT_ANY );
   PHB_ITEM p2    = hb_param( 2, HB_IT_ANY );
   PHB_ITEM p3    = hb_param( 3, HB_IT_ANY );
   char     szIdent[ HB_PATH_MAX + 16 ];

   s_audit_init_once();

   if( ! p1 || ! HB_IS_STRING( p1 ) || ! *hb_itemGetCPtr( p1 ) )
   {
      hb_errRT_BASE( EG_ARG, 2032,
         "CDXEx_Audit: first argument must be a non-empty table name",
         "CDXEx_Audit", HB_ERR_ARGS_BASEPARAMS );
      return;
   }

   s_normalize_identity( hb_itemGetCPtr( p1 ), szIdent, sizeof( szIdent ) );

   /* Shape: CDXEx_Audit( cTable, NIL ) -> unregister */
   if( nArgs == 2 && p2 && HB_IS_NIL( p2 ) )
   {
      s_triggers_remove_table( szIdent );
      /* Sprint 8 Fase B: refresh fAudited/fAuditRead on already-open areas */
      hb_cdxexRefreshAuditAll();
      hb_retl( HB_TRUE );
      return;
   }

   /* Validate optional block */
   if( nArgs >= 2 && p2 && ! HB_IS_NIL( p2 ) &&
       ! HB_IS_BLOCK( p2 ) && ! HB_IS_EVALITEM( p2 ) )
   {
      hb_errRT_BASE( EG_ARG, 2032,
         "CDXEx_Audit: second argument must be a codeblock or NIL",
         "CDXEx_Audit", HB_ERR_ARGS_BASEPARAMS );
      return;
   }

   if( nArgs >= 3 && p3 && ! HB_IS_NIL( p3 ) && ! HB_IS_LOGICAL( p3 ) )
   {
      hb_errRT_BASE( EG_ARG, 2032,
         "CDXEx_Audit: third argument (lRead) must be logical",
         "CDXEx_Audit", HB_ERR_ARGS_BASEPARAMS );
      return;
   }

   {
      PHB_ITEM pBlock = ( nArgs >= 2 && p2 && ! HB_IS_NIL( p2 ) ) ? p2 : NULL;
      HB_BOOL  lRead  = ( nArgs >= 3 && p3 && HB_IS_LOGICAL( p3 ) ) ? hb_itemGetL( p3 ) : HB_FALSE;
      s_triggers_add( szIdent, pBlock, lRead );
   }

   /* Sprint 8 Fase B: propagate audit resolution to areas already open */
   hb_cdxexRefreshAuditAll();

   hb_retl( HB_TRUE );
}

/* ---------- HB_FUNC: CDXEx_AuditUser ---------------------------------- */
/*
 * CDXEx_AuditUser()                             -> xPrev    (query only)
 * CDXEx_AuditUser( cUser [, xCargo] )           -> xPrev
 * CDXEx_AuditUser( bBlock )                     -> xPrev
 * CDXEx_AuditUser( NIL )                        -> xPrev    (clear)
 */
HB_FUNC( CDXEX_AUDITUSER )
{
   int      nArgs = hb_pcount();
   PHB_ITEM p1    = hb_param( 1, HB_IT_ANY );
   PHB_ITEM p2    = hb_param( 2, HB_IT_ANY );

   /* Return previous user value (string if present, else NIL). */
   if( s_pUser )
      hb_itemReturn( s_pUser );
   else
      hb_ret();

   if( nArgs == 0 )
      return;   /* query only */

   if( p1 && HB_IS_NIL( p1 ) )
   {
      s_release( &s_pUser );
      s_release( &s_pCargo );
      return;
   }

   if( p1 && HB_IS_STRING( p1 ) )
   {
      s_setItem( &s_pUser, p1 );
      if( p2 )
         s_setItem( &s_pCargo, p2 );
      else
         s_release( &s_pCargo );
      return;
   }

   if( p1 && ( HB_IS_BLOCK( p1 ) || HB_IS_EVALITEM( p1 ) ) )
   {
      s_setItem( &s_pUser, p1 );
      /* dynamic: session cargo cleared; block decides per-event */
      s_release( &s_pCargo );
      return;
   }

   hb_errRT_BASE( EG_ARG, 2033,
      "CDXEx_AuditUser: first argument must be a string, codeblock or NIL",
      "CDXEx_AuditUser", HB_ERR_ARGS_BASEPARAMS );
}

/* ---------- HB_FUNC: CDXEx_AuditBroken (Sprint 6 test entry point) ---- */
/*
 * CDXEx_AuditBroken() -> .T. iff a user codeblock (trigger, AuditUser
 * block, USER sink) has failed since the last successful InitAudit().
 */
HB_FUNC( CDXEX_AUDITBROKEN )
{
   hb_retl( s_fUserBroken );
}

/* ---------- HB_FUNC: CDXEx_AuditEmit (Sprint 1 test entry point) ------ */
/*
 * CDXEx_AuditEmit( cTable, cCmd [, hExtra] ) -> lDispatched
 *
 * Test-only helper used by the Sprint 1 sample to exercise the pipeline
 * before Sprint 2 wires real RDD hooks.  hExtra may carry 'field',
 * 'old', 'new', 'value', 'cargo', 'recno', 'alias', 'area'.             */
HB_FUNC( CDXEX_AUDITEMIT )
{
   PHB_ITEM pTable = hb_param( 1, HB_IT_STRING );
   PHB_ITEM pCmd   = hb_param( 2, HB_IT_STRING );
   PHB_ITEM pExtra = hb_param( 3, HB_IT_HASH );
   PHB_ITEM pEvent;
   HB_ERRCODE rc;

   if( ! pTable || ! pCmd )
   {
      hb_errRT_BASE( EG_ARG, 2034,
         "CDXEx_AuditEmit: cTable and cCmd are required strings",
         "CDXEx_AuditEmit", HB_ERR_ARGS_BASEPARAMS );
      return;
   }

   s_audit_init_once();

   pEvent = s_event_new( hb_itemGetCPtr( pTable ), hb_itemGetCPtr( pCmd ) );

   if( pExtra )
   {
      HB_SIZE n = hb_hashLen( pExtra );
      HB_SIZE i;
      for( i = 1; i <= n; ++i )
      {
         PHB_ITEM pK = hb_hashGetKeyAt( pExtra, i );
         PHB_ITEM pV = hb_hashGetValueAt( pExtra, i );
         if( pK && pV && HB_IS_STRING( pK ) )
            s_event_set( pEvent, hb_itemGetCPtr( pK ), pV );
      }
   }

   /* CDXEx_AuditEmit is not called from a work area, so use the DBFCDXEX
    * default session resolver as a test-only fallback.  Production code
    * goes through the RDD overrides which carry a per-area hook.  Paso 7
    * stopped registering any DBFCDXEX hook on the global registry, so we
    * can no longer read it back from there.                              */
   rc = s_audit_dispatch( pEvent, cdxex_audit_default_session_hook() );

   hb_itemRelease( pEvent );

   hb_retl( rc == HB_SUCCESS );
}

/* ---------- HB_FUNC: CDXEx_AuditProfile / CDXEx_AuditProfileReset ------
 *
 * CDXEx_AuditProfile( [ lReset := .T. ] ) -> hStats
 *    hStats[ "<phase>" ] := { nMs, nCount }
 *       phases: "total", "identity", "trigger", "session", "filter",
 *               "hash_build", "sink_open", "sink_append",
 *               "sink_write", "sink_flush"
 *    The default is to snapshot AND reset in one call, so successive
 *    phases of a benchmark are independent.
 *
 * CDXEx_AuditProfileReset()             -> NIL
 *    Zeroes the accumulators without returning anything.               */
HB_FUNC( CDXEX_AUDITPROFILE )
{
   HB_BOOL  fReset = HB_TRUE;
   PHB_ITEM pOut;
   int      i;

   if( hb_param( 1, HB_IT_LOGICAL ) != NULL )
      fReset = hb_parl( 1 );

   pOut = hb_itemNew( NULL );
   hb_hashNew( pOut );
   for( i = 0; i < PROF_N_; ++i )
   {
      PHB_ITEM pKey  = hb_itemPutC( NULL, s_szProfNames[ i ] );
      PHB_ITEM pPair = hb_itemArrayNew( 2 );
      hb_itemPutND( hb_arrayGetItemPtr( pPair, 1 ),
                    s_prof_ticks_to_ms( s_profAcc[ i ] ) );
      hb_itemPutNInt( hb_arrayGetItemPtr( pPair, 2 ),
                      ( HB_MAXINT ) s_profCount[ i ] );
      hb_hashAdd( pOut, pKey, pPair );
      hb_itemRelease( pKey );
      hb_itemRelease( pPair );
   }

   if( fReset )
   {
      for( i = 0; i < PROF_N_; ++i )
      {
         s_profAcc  [ i ] = 0;
         s_profCount[ i ] = 0;
      }
   }

   hb_itemReturnRelease( pOut );
}

HB_FUNC( CDXEX_AUDITPROFILERESET )
{
   int i;
   for( i = 0; i < PROF_N_; ++i )
   {
      s_profAcc  [ i ] = 0;
      s_profCount[ i ] = 0;
   }
}

/* ---------- HB_FUNC: CDXEx_AuditReadRow (release gate helper) ---------
 *
 * CDXEx_AuditReadRow() -> hRow
 *
 * Reads OLD, NEW and CARGO from the current record of the audit work
 * area currently selected by the caller.  Resolves overflow markers
 * ("_O:<FIELD>") against the EXTRA memo column and deserializes the
 * typed prefix ("N:", "C:", "M:", "L:T"/"L:F", "D:", "T:", "U:") back
 * to the original Harbour value.  Does NOT move the record pointer
 * nor touch locks.  Returns a hash:
 *       hRow[ "OLD" ]   := <value>
 *       hRow[ "NEW" ]   := <value>
 *       hRow[ "CARGO" ] := <value>
 * Raises 2001 (EG_NOTABLE) if the current area is not a valid audit
 * sink (missing OLD/NEW/CARGO/EXTRA); raises 2031 (EG_ARG) if an
 * overflow marker has no matching EXTRA entry, the EXTRA buffer is
 * malformed (bad length header or declared length past end), or a
 * serialized prefix is unknown / malformed.
 * Trailing spaces on OLD/NEW/CARGO are preserved byte-exact: the
 * writer forces overflow whenever a serialized value would end on a
 * space, and EXTRA entries carry explicit byte lengths so TAB, LF,
 * NUL and trailing spaces round-trip identically.                   */

static HB_SIZE s_rtrim_spaces( const char * sz, HB_SIZE n )
{
   while( n > 0 && sz[ n - 1 ] == ' ' )
      --n;
   return n;
}

static PHB_ITEM s_audit_deserialize( const char * szSer, HB_SIZE nLen )
{
   if( nLen == 3 && szSer[ 0 ] == 'L' && szSer[ 1 ] == ':' )
   {
      if( szSer[ 2 ] == 'T' ) return hb_itemPutL( NULL, HB_TRUE  );
      if( szSer[ 2 ] == 'F' ) return hb_itemPutL( NULL, HB_FALSE );
      return NULL;
   }
   if( nLen >= 2 && szSer[ 1 ] == ':' )
   {
      char         c      = szSer[ 0 ];
      const char * szRest = szSer + 2;
      HB_SIZE      nRest  = nLen - 2;

      if( c == 'N' )
      {
         if( nRest == 0 )
            return hb_itemNew( NULL );   /* NIL */
         else
         {
            HB_SIZE k;
            HB_BOOL fFloat = HB_FALSE;
            for( k = 0; k < nRest; ++k )
            {
               char ch = szRest[ k ];
               if( ch == '.' || ch == 'e' || ch == 'E' )
                  { fFloat = HB_TRUE; break; }
            }
            if( fFloat )
               return hb_itemPutND( NULL, hb_strVal( szRest, nRest ) );
            else
            {
               int iOverflow = 0;
               HB_MAXINT n = hb_strValInt( szRest, &iOverflow );
               if( iOverflow )
                  return hb_itemPutND( NULL, hb_strVal( szRest, nRest ) );
               return hb_itemPutNInt( NULL, n );
            }
         }
      }
      if( c == 'C' || c == 'M' )
         return hb_itemPutCL( NULL, szRest, nRest );
      if( c == 'U' && nRest == 0 )
         return hb_itemNew( NULL );      /* unknown -> NIL */
      if( c == 'D' )
      {
         if( nRest == 0 )
            return hb_itemPutDL( NULL, 0 );
         if( nRest == 8 )
         {
            char szTmp[ 9 ];
            memcpy( szTmp, szRest, 8 );
            szTmp[ 8 ] = '\0';
            return hb_itemPutDS( NULL, szTmp );
         }
         return NULL;
      }
      if( c == 'T' && nRest == 17 )
      {
         long lJulian = 0, lMilli = 0;
         char szTmp[ 18 ];
         memcpy( szTmp, szRest, 17 );
         szTmp[ 17 ] = '\0';
         hb_timeStampStrRawGet( szTmp, &lJulian, &lMilli );
         return hb_itemPutTDT( NULL, lJulian, lMilli );
      }
   }
   return NULL;
}

/* Walk `pExtra`/`nExtra` entry by entry looking for `szField`.  Each
 * entry has the shape "<NAME>\t<N>\t<Nbytes>" with N as a decimal
 * byte count: the walker reads exactly N bytes for the payload so it
 * is safe for any binary content (TAB, LF, NUL, trailing spaces).
 * On match returns a pointer to the payload and writes its byte
 * length to *pnLen.  Returns NULL if `szField` is absent, if the
 * length header is malformed, or if the declared length extends past
 * the end of the buffer -- the caller maps NULL to error 2031.      */
static const char * s_extra_find( const char * pExtra, HB_SIZE nExtra,
                                  const char * szField, HB_SIZE * pnLen )
{
   HB_SIZE nField = strlen( szField );
   HB_SIZE pos    = 0;

   if( ! pExtra || nExtra == 0 )
      return NULL;

   while( pos < nExtra )
   {
      HB_SIZE nameStart = pos;
      HB_SIZE nameEnd, lenStart, lenEnd, k;
      HB_SIZE nPayload = 0;

      while( pos < nExtra && pExtra[ pos ] != '\t' )
         ++pos;
      if( pos >= nExtra )
         return NULL;            /* no \t terminating field name  */
      nameEnd = pos;
      ++pos;                     /* skip \t after field name      */

      lenStart = pos;
      while( pos < nExtra && pExtra[ pos ] != '\t' )
         ++pos;
      if( pos >= nExtra )
         return NULL;            /* no \t terminating length      */
      lenEnd = pos;
      if( lenEnd == lenStart || ( lenEnd - lenStart ) > 10 )
         return NULL;            /* empty / absurdly long digits  */
      for( k = lenStart; k < lenEnd; ++k )
      {
         char d = pExtra[ k ];
         if( d < '0' || d > '9' )
            return NULL;         /* non-digit in length           */
         nPayload = nPayload * 10 + ( HB_SIZE ) ( d - '0' );
      }
      ++pos;                     /* skip \t after length          */

      if( pos + nPayload > nExtra )
         return NULL;            /* declared length overflows buf */

      if( ( nameEnd - nameStart ) == nField &&
          memcmp( pExtra + nameStart, szField, nField ) == 0 )
      {
         *pnLen = nPayload;
         return pExtra + pos;
      }

      pos += nPayload;
   }
   return NULL;
}

HB_FUNC( CDXEX_AUDITREADROW )
{
   AREAP        pArea = ( AREAP ) hb_rddGetCurrentWorkAreaPointer();
   HB_USHORT    nOld, nNew, nCargo, nExtra;
   PHB_ITEM     pInline[ 3 ];
   PHB_ITEM     pExtraIt;
   const char * szExtra;
   HB_SIZE      nExtraLen;
   const char * aNames[ 3 ] = { "OLD", "NEW", "CARGO" };
   PHB_ITEM     pOut;
   int          i;

   if( ! pArea )
   {
      hb_errRT_BASE( EG_NOTABLE, 2001,
         "CDXEx_AuditReadRow: no current workarea",
         "CDXEx_AuditReadRow", 0 );
      return;
   }
   nOld   = hb_rddFieldIndex( pArea, "OLD"   );
   nNew   = hb_rddFieldIndex( pArea, "NEW"   );
   nCargo = hb_rddFieldIndex( pArea, "CARGO" );
   nExtra = hb_rddFieldIndex( pArea, "EXTRA" );
   if( nOld == 0 || nNew == 0 || nCargo == 0 || nExtra == 0 )
   {
      hb_errRT_BASE( EG_NOTABLE, 2001,
         "CDXEx_AuditReadRow: current area is not a valid audit sink "
         "(missing OLD/NEW/CARGO/EXTRA)",
         "CDXEx_AuditReadRow", 0 );
      return;
   }

   pInline[ 0 ] = hb_itemNew( NULL );
   pInline[ 1 ] = hb_itemNew( NULL );
   pInline[ 2 ] = hb_itemNew( NULL );
   pExtraIt     = hb_itemNew( NULL );

   if( SELF_GETVALUE( pArea, nOld,   pInline[ 0 ] ) != HB_SUCCESS ||
       SELF_GETVALUE( pArea, nNew,   pInline[ 1 ] ) != HB_SUCCESS ||
       SELF_GETVALUE( pArea, nCargo, pInline[ 2 ] ) != HB_SUCCESS ||
       SELF_GETVALUE( pArea, nExtra, pExtraIt )     != HB_SUCCESS )
   {
      hb_itemRelease( pInline[ 0 ] );
      hb_itemRelease( pInline[ 1 ] );
      hb_itemRelease( pInline[ 2 ] );
      hb_itemRelease( pExtraIt );
      hb_errRT_BASE( EG_READ, 2012,
         "CDXEx_AuditReadRow: failed to read inline / EXTRA columns",
         "CDXEx_AuditReadRow", 0 );
      return;
   }

   szExtra   = hb_itemGetCPtr( pExtraIt );
   nExtraLen = hb_itemGetCLen( pExtraIt );

   pOut = hb_hashNew( NULL );

   for( i = 0; i < 3; ++i )
   {
      const char * szRaw = hb_itemGetCPtr( pInline[ i ] );
      HB_SIZE      nRaw  = hb_itemGetCLen( pInline[ i ] );
      HB_SIZE      nTrim = s_rtrim_spaces( szRaw, nRaw );
      const char * szSer;
      HB_SIZE      nSer;
      char         szMarker[ 80 ];
      HB_SIZE      nMarker;
      PHB_ITEM     pVal;

      hb_snprintf( szMarker, sizeof( szMarker ), "_O:%s", aNames[ i ] );
      nMarker = strlen( szMarker );

      if( nTrim == nMarker && memcmp( szRaw, szMarker, nMarker ) == 0 )
      {
         szSer = s_extra_find( szExtra, nExtraLen, aNames[ i ], &nSer );
         if( szSer == NULL )
         {
            char szMsg[ 160 ];
            hb_snprintf( szMsg, sizeof( szMsg ),
               "CDXEx_AuditReadRow: overflow marker %s missing or EXTRA malformed",
               szMarker );
            hb_itemRelease( pInline[ 0 ] );
            hb_itemRelease( pInline[ 1 ] );
            hb_itemRelease( pInline[ 2 ] );
            hb_itemRelease( pExtraIt );
            hb_itemRelease( pOut );
            hb_errRT_BASE( EG_ARG, 2031, szMsg,
               "CDXEx_AuditReadRow", 0 );
            return;
         }
      }
      else
      {
         szSer = szRaw;
         nSer  = nTrim;
      }

      pVal = s_audit_deserialize( szSer, nSer );
      if( pVal == NULL )
      {
         char szMsg[ 160 ];
         hb_snprintf( szMsg, sizeof( szMsg ),
            "CDXEx_AuditReadRow: malformed or unknown prefix in %s",
            aNames[ i ] );
         hb_itemRelease( pInline[ 0 ] );
         hb_itemRelease( pInline[ 1 ] );
         hb_itemRelease( pInline[ 2 ] );
         hb_itemRelease( pExtraIt );
         hb_itemRelease( pOut );
         hb_errRT_BASE( EG_ARG, 2031, szMsg,
            "CDXEx_AuditReadRow", 0 );
         return;
      }
      {
         PHB_ITEM pK = hb_itemPutC( NULL, aNames[ i ] );
         hb_hashAdd( pOut, pK, pVal );
         hb_itemRelease( pK );
         hb_itemRelease( pVal );
      }
   }

   hb_itemRelease( pInline[ 0 ] );
   hb_itemRelease( pInline[ 1 ] );
   hb_itemRelease( pInline[ 2 ] );
   hb_itemRelease( pExtraIt );
   hb_itemReturnRelease( pOut );
}
