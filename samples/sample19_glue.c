/*-----------------------------------------------------------
  File ......: sample19_glue.c
  Author.....: Charly 9000
  Created....: 2026-12-28
  Modified...: 2026-12-28
  Version....: 1.0.0
  Description: C glue for sample19.prg.  Installs logging-only
               hooks on top of the DBFCDXEX 2.2 public hook API
               so the .prg driver can observe every CDX page
               I/O, every REINDEX sort-temp slice, and every
               DBF record / FPT memo block without touching the
               RDD.  The hooks do not transform the buffer --
               they just write one line per call to an open
               stdio FILE* and keep running counters.
  Usage      : Linked into sample19.exe (see sample19.hbp).
               Driven from Harbour via:
                 SAMPLE19_OPEN_LOG( cPath )  -> lOK
                 SAMPLE19_INSTALL_HOOKS()    -> lOK
                 SAMPLE19_UNINSTALL_HOOKS()  -> lOK
                 SAMPLE19_CLOSE_LOG()        -> lOK
                 SAMPLE19_COUNTERS()         -> aStats
                 SAMPLE19_RESET_COUNTERS()
  Notes      : Didactic companion to Harbour's usrrdd/exlog.prg
               but one layer lower: exlog taps into DBFCDX via
               the USRRDD inheritance chain; sample19 taps the
               shared I/O path via the new DBFCDXEX 2.2 hooks,
               so logging works without owning the RDD.  The
               previous hook pointers are preserved on install
               and restored on uninstall so DBFCDXEX crypto
               defaults survive the sample.
 -----------------------------------------------------------*/

#include <stdio.h>
#include <string.h>

#include "hbapi.h"
#include "hbapiitm.h"

#include "hbcdxhook.h"
#include "hbdbfhook.h"
#include "hbcdxsort.h"

/* ---------- state ----------------------------------------------------- */

static FILE *            s_fpLog        = NULL;
static HB_SIZE           s_nPageCalls   = 0;
static HB_SIZE           s_nSortCalls   = 0;
static HB_SIZE           s_nDbfRecCalls = 0;
static HB_SIZE           s_nFptMemoCalls= 0;
static HB_SIZE           s_nPageBytes   = 0;
static HB_SIZE           s_nSortBytes   = 0;
static HB_SIZE           s_nDbfBytes    = 0;
static HB_SIZE           s_nFptBytes    = 0;

/* Previous hook pointers captured at install time so Uninstall can
 * restore DBFCDXEX's defaults (or NULL if the lib is not linked). */
static HB_CDX_PAGE_HOOK  s_pPagePrev = NULL;
static HB_DBF_DATA_HOOK  s_pDataPrev = NULL;
static HB_CDX_SORT_HOOK  s_pSortPrev = NULL;
static HB_BOOL           s_fInstalled = HB_FALSE;

/* ---------- logging helpers ------------------------------------------- */

static void log_line( const char * zLine )
{
   if( s_fpLog != NULL )
   {
      fputs( zLine, s_fpLog );
      fputc( '\n', s_fpLog );
      fflush( s_fpLog );
   }
}

/* ---------- hooks ----------------------------------------------------- */

/* CDX page hook.  Fires on every index-page write and read, both from
 * DBFCDX plain and from DBFCDXEX overrides.  pBuf is not modified. */
static HB_BOOL log_pageHook( void *    pCdxIndex,
                             HB_ULONG  ulPage,
                             HB_BYTE * pBuf,
                             HB_SIZE   nSize,
                             HB_BOOL   fWrite )
{
   char buf[ 128 ];

   HB_SYMBOL_UNUSED( pCdxIndex );
   HB_SYMBOL_UNUSED( pBuf );

   s_nPageCalls++;
   s_nPageBytes += nSize;

   hb_snprintf( buf, sizeof( buf ),
                "[CDX-PAGE ] %-5s ulPage=%-8lu nSize=%lu",
                fWrite ? "WRITE" : "READ",
                ( unsigned long ) ulPage,
                ( unsigned long ) nSize );
   log_line( buf );

   /* Chain to the previous hook so DBFCDXEX crypto still runs if linked. */
   if( s_pPagePrev != NULL )
      return s_pPagePrev( pCdxIndex, ulPage, pBuf, nSize, fWrite );

   return HB_TRUE;
}

/* DBF / FPT data hook.  Only fires from DBFCDXEX overrides (plain DBFCDX
 * does not call it today).  Useful to trace record and memo traffic. */
static HB_BOOL log_dataHook( void *     pArea,
                             HB_FOFFSET nonce,
                             HB_UCHAR   uKind,
                             HB_BYTE *  pBuf,
                             HB_SIZE    nSize,
                             HB_BOOL    fWrite )
{
   char buf[ 160 ];
   const char * zKind = ( uKind == HB_DBF_HOOK_REC )  ? "DBF-REC " :
                        ( uKind == HB_DBF_HOOK_MEMO ) ? "FPT-MEMO" :
                                                        "UNKNOWN ";

   HB_SYMBOL_UNUSED( pBuf );

   if( uKind == HB_DBF_HOOK_REC )
   {
      s_nDbfRecCalls++;
      s_nDbfBytes += nSize;
   }
   else if( uKind == HB_DBF_HOOK_MEMO )
   {
      s_nFptMemoCalls++;
      s_nFptBytes += nSize;
   }

   hb_snprintf( buf, sizeof( buf ),
                "[%s] %-5s nonce=%-10lld nSize=%lu",
                zKind,
                fWrite ? "WRITE" : "READ",
                ( long long ) nonce,
                ( unsigned long ) nSize );
   log_line( buf );

   if( s_pDataPrev != NULL )
      return s_pDataPrev( pArea, nonce, uKind, pBuf, nSize, fWrite );

   return HB_TRUE;
}

/* CDX REINDEX sort-temp hook.  Only fires when an INDEX ON spills the key
 * buffer to a temp file (large keys or many rows). */
static HB_BOOL log_sortHook( void *     pCdxArea,
                             HB_BYTE *  pBuf,
                             HB_SIZE    nSize,
                             HB_FOFFSET nFilePos,
                             HB_BOOL    fWrite )
{
   char buf[ 128 ];

   HB_SYMBOL_UNUSED( pBuf );

   s_nSortCalls++;
   s_nSortBytes += nSize;

   hb_snprintf( buf, sizeof( buf ),
                "[CDX-SORT ] %-5s nFilePos=%-10lld nSize=%lu",
                fWrite ? "WRITE" : "READ",
                ( long long ) nFilePos,
                ( unsigned long ) nSize );
   log_line( buf );

   if( s_pSortPrev != NULL )
      return s_pSortPrev( pCdxArea, pBuf, nSize, nFilePos, fWrite );

   return HB_TRUE;
}

/* ---------- Harbour API ----------------------------------------------- */

/* SAMPLE19_OPEN_LOG( cPath ) -> lOK
 *
 * Opens the destination log file in text append mode.  Each hook call
 * from then on writes one line to it. */
HB_FUNC( SAMPLE19_OPEN_LOG )
{
   const char * zPath = hb_parc( 1 );

   if( s_fpLog != NULL )
   {
      fclose( s_fpLog );
      s_fpLog = NULL;
   }

   if( zPath != NULL )
      s_fpLog = hb_fopen( zPath, "w" );

   hb_retl( s_fpLog != NULL );
}

HB_FUNC( SAMPLE19_CLOSE_LOG )
{
   if( s_fpLog != NULL )
   {
      fclose( s_fpLog );
      s_fpLog = NULL;
   }
   hb_retl( HB_TRUE );
}

/* SAMPLE19_INSTALL_HOOKS() -> lOK
 *
 * Captures the previously registered hooks (DBFCDXEX defaults or NULL)
 * and swaps in the logging hooks.  Chain calls restore the original
 * behaviour, so crypto keeps working if DBFCDXEX is linked. */
HB_FUNC( SAMPLE19_INSTALL_HOOKS )
{
   if( ! s_fInstalled )
   {
      s_pPagePrev  = hb_cdxPageHookGet();
      s_pDataPrev  = hb_dbfDataHookGet();
      s_pSortPrev  = hb_cdxSortHookGet();
      s_fInstalled = HB_TRUE;
   }
   hb_cdxPageHookSet( log_pageHook );
   hb_dbfDataHookSet( log_dataHook );
   hb_cdxSortHookSet( log_sortHook );
   hb_retl( HB_TRUE );
}

/* SAMPLE19_UNINSTALL_HOOKS() -> lOK
 *
 * Restores the hooks captured at Install time. */
HB_FUNC( SAMPLE19_UNINSTALL_HOOKS )
{
   hb_cdxPageHookSet( s_pPagePrev );
   hb_dbfDataHookSet( s_pDataPrev );
   hb_cdxSortHookSet( s_pSortPrev );
   s_pPagePrev  = NULL;
   s_pDataPrev  = NULL;
   s_pSortPrev  = NULL;
   s_fInstalled = HB_FALSE;
   hb_retl( HB_TRUE );
}

HB_FUNC( SAMPLE19_RESET_COUNTERS )
{
   s_nPageCalls    = 0;
   s_nSortCalls    = 0;
   s_nDbfRecCalls  = 0;
   s_nFptMemoCalls = 0;
   s_nPageBytes    = 0;
   s_nSortBytes    = 0;
   s_nDbfBytes     = 0;
   s_nFptBytes     = 0;
}

/* SAMPLE19_COUNTERS() -> { page, sort, dbf, fpt, pageBytes, sortBytes,
 *                          dbfBytes, fptBytes } */
HB_FUNC( SAMPLE19_COUNTERS )
{
   PHB_ITEM pRet = hb_itemArrayNew( 8 );
   hb_arraySetNS( pRet, 1, s_nPageCalls );
   hb_arraySetNS( pRet, 2, s_nSortCalls );
   hb_arraySetNS( pRet, 3, s_nDbfRecCalls );
   hb_arraySetNS( pRet, 4, s_nFptMemoCalls );
   hb_arraySetNS( pRet, 5, s_nPageBytes );
   hb_arraySetNS( pRet, 6, s_nSortBytes );
   hb_arraySetNS( pRet, 7, s_nDbfBytes );
   hb_arraySetNS( pRet, 8, s_nFptBytes );
   hb_itemReturnRelease( pRet );
}
