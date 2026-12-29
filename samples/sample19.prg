/*-----------------------------------------------------------
  File ......: sample19.prg
  Author.....: Charly 9000
  Created....: 2026-12-28
  Modified...: 2026-12-28
  Version....: 1.0.0
  Description: Didactic showcase of the DBFCDXEX 2.2 public
               hook API.  Installs a set of logging hooks from
               a companion C glue (sample19_glue.c) on top of
               the shared DBFCDX I/O path, exercises a small
               table, then dumps the recorded events plus a
               call/bytes summary.  Modeled after Harbour's
               usrrdd/exlog.prg but one layer lower: exlog
               derives a new RDD from DBFCDX via USRRDD and
               logs RDD-level operations; sample19 taps the
               process-global hooks exported by DBFCDXEX 2.2
               and logs the underlying I/O (CDX pages, REINDEX
               sort slices, and DBF/FPT blocks when DBFCDXEX is
               active).
  Usage      : go_msvc64_s19 sample19
               The run creates a scratch directory with a small
               table, writes the event log to sample19.log in
               the current directory, and prints a summary to
               stdout.
  Notes      : When linked next to DBFCDXEX the sample preserves
               the DBFCDXEX crypto defaults: Install captures
               the previous hook pointers and the logging hooks
               chain to them, so a USE ... PASSWORD still gets
               encryption on top of the trace.
 -----------------------------------------------------------*/

#include "dbinfo.ch"
#include "fileio.ch"

/* We register our own hooks on top of the shared DBFCDX I/O path,
 * so plain DBFCDX is enough to make the sample self-contained.
 * REQUEST DBFCDXEX is optional -- the chain-call pattern in the
 * glue means it keeps working if linked. */
REQUEST DBFCDX

#define N_RECS  200

PROCEDURE Main()

   LOCAL cDir  := "sample19_data"
   LOCAL cDbf  := cDir + hb_ps() + "demo"
   LOCAL cLog  := "sample19.log"
   LOCAL aStr  := { { "ID",   "N",  8, 0 }, ;
                    { "NAME", "C", 30, 0 }, ;
                    { "CITY", "C", 20, 0 } }
   LOCAL i
   LOCAL aCount

   /* Scratch workspace; wiped on entry and left in place at exit
    * so the generated files (.dbf/.cdx/.fpt) can be inspected. */
   PrepareDir( cDir )

   OutStd( "sample19 -- DBFCDXEX 2.2 hook tracing demo" + hb_eol() )
   OutStd( "-------------------------------------------" + hb_eol() )

   /* Open the destination log and register the logging hooks.
    * From here on every CDX page I/O, every REINDEX sort slice
    * and (when DBFCDXEX is active) every DBF/FPT block will
    * append one line to cLog. */
   IF ! Sample19_Open_Log( cLog )
      OutStd( "ERROR: cannot open " + cLog + hb_eol() )
      RETURN
   ENDIF
   Sample19_Reset_Counters()
   Sample19_Install_Hooks()

   /* Scene 1 -- work on a DBFCDX table with the hooks active. */

   dbCreate( cDbf, aStr, "DBFCDX" )
   USE ( cDbf ) VIA "DBFCDX" NEW ALIAS DEMO
   FOR i := 1 TO N_RECS
      APPEND BLANK
      FIELD->ID   := i
      FIELD->NAME := "name_" + StrZero( i, 6 )
      FIELD->CITY := "city_" + StrZero( i, 4 )
   NEXT
   INDEX ON DEMO->ID TAG IDX_ID TO ( cDbf )
   dbSeek( 100 )
   OutStd( "SEEK(100) -> RecNo=" + hb_NToS( RecNo() ) + hb_eol() )
   dbGoTop()
   DO WHILE ! Eof()
      dbSkip()
   ENDDO
   USE

   /* Scene 2 -- same table, but with the hooks uninstalled.
    * The log file will show no additional lines. */

   Sample19_Uninstall_Hooks()
   USE ( cDbf ) VIA "DBFCDX" NEW ALIAS DEMO
   dbGoTop()
   dbSkip()
   USE

   /* Close the log so the summary read below is consistent. */
   Sample19_Close_Log()

   /* Report. */

   OutStd( hb_eol() + "Counters (hooks active during Scene 1 only)" + hb_eol() )
   OutStd(           "-------------------------------------------" + hb_eol() )
   aCount := Sample19_Counters()
   OutStd( "CDX page  hook : " + ;
           PadL( hb_NToS( aCount[ 1 ] ), 6 ) + " calls, " + ;
           PadL( hb_NToS( aCount[ 5 ] ), 8 ) + " bytes" + hb_eol() )
   OutStd( "CDX sort  hook : " + ;
           PadL( hb_NToS( aCount[ 2 ] ), 6 ) + " calls, " + ;
           PadL( hb_NToS( aCount[ 6 ] ), 8 ) + " bytes" + hb_eol() )
   OutStd( "DBF rec   hook : " + ;
           PadL( hb_NToS( aCount[ 3 ] ), 6 ) + " calls, " + ;
           PadL( hb_NToS( aCount[ 7 ] ), 8 ) + " bytes" + hb_eol() )
   OutStd( "FPT memo  hook : " + ;
           PadL( hb_NToS( aCount[ 4 ] ), 6 ) + " calls, " + ;
           PadL( hb_NToS( aCount[ 8 ] ), 8 ) + " bytes" + hb_eol() )

   OutStd( hb_eol() + "First 12 lines of " + cLog + hb_eol() )
   OutStd(           "---------------------" + hb_eol() )
   DumpFirstLines( cLog, 12 )

   OutStd( hb_eol() + "Done.  Full log in " + cLog + "  (" + ;
           hb_NToS( hb_FSize( cLog ) ) + " bytes)" + hb_eol() )

RETURN

/*-----------------------------------------------------------
 * PrepareDir( cDir )  -- wipe & recreate the scratch workspace.
 -----------------------------------------------------------*/
STATIC PROCEDURE PrepareDir( cDir )
   LOCAL cFile
   IF hb_DirExists( cDir )
      FOR EACH cFile IN Directory( cDir + hb_ps() + "*.*" )
         FErase( cDir + hb_ps() + cFile[ 1 ] )
      NEXT
   ELSE
      hb_DirCreate( cDir )
   ENDIF
RETURN

/*-----------------------------------------------------------
 * DumpFirstLines( cFile, nLimit )
 *
 * Echoes up to nLimit lines of cFile to stdout.  Used by the
 * demo to show what the hooks recorded without requiring an
 * external pager.
 -----------------------------------------------------------*/
STATIC PROCEDURE DumpFirstLines( cFile, nLimit )
   LOCAL aLines, i, nTop
   IF ! File( cFile )
      OutStd( "  (cannot open " + cFile + ")" + hb_eol() )
      RETURN
   ENDIF
   aLines := hb_ATokens( hb_MemoRead( cFile ), Chr( 10 ) )
   nTop   := Min( nLimit, Len( aLines ) )
   FOR i := 1 TO nTop
      OutStd( "  " + StrTran( aLines[ i ], Chr( 13 ), "" ) + hb_eol() )
   NEXT
RETURN
