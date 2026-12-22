/*-----------------------------------------------------------
  File ......: sample18.prg
  Author.....: Charly 9000
  Created....: 2026-12-20
  Modified...: 2026-12-20
  Version....: 1.1.0
  Description: Real-world showcase of `USE ... PASSWORD "..."
               WITH AUDIT bBlock`.  A small HR table is opened
               in three successive scenes, each wired to a
               different audit sink:
                 Scene 1 - DBF sink, encrypted audit.dbf
                 Scene 2 - FILE sink, TSV log
                 Scene 3 - USER sink, live codeblock
               Each scene asserts the expected event counts
               with PASS|FAIL lines.  After the last scene the
               sample opens an interactive Browse() on the
               encrypted audit.dbf produced by scene 1.
  Usage      : go_msvc64 sample18           (interactive)
               sample18 --auto               (skip final Browse)
  Notes      : Uses a scratch `sample18_data/` directory that is
               wiped at the start of the run and left in place
               at the end so the generated files (encrypted
               employees.dbf, encrypted audit.dbf, audit.log)
               can be inspected.  The Browse() closes with ESC.
               In `--auto` mode the sample runs headless: no
               `inkey(0)` wait, no `Browse()`.  Intended for CI
               and automated suites.
 -----------------------------------------------------------*/

#include "dbfcdxex.ch"
#include "inkey.ch"

REQUEST DBFCDXEX

#define DATA_PASS   "EmployeeSecretKey-2026"
#define AUDIT_PASS  "AuditVaultKey-2026"
#define SALARY_CAP  100000

STATIC s_cDir
STATIC s_aLive := {}
STATIC s_nTotal := 0
STATIC s_nPass  := 0
STATIC s_nFail  := 0

STATIC FUNCTION employeeStruct()
RETURN { { "ID",     "N",   6, 0 }, ;
         { "NAME",   "C",  30, 0 }, ;
         { "ROLE",   "C",  20, 0 }, ;
         { "SALARY", "N",  10, 2 }, ;
         { "HIRED",  "D",   8, 0 } }

STATIC FUNCTION dataPath( cBase )
RETURN s_cDir + hb_ps() + cBase

STATIC PROCEDURE sectionHead( cTitle )
   OutStd( hb_eol() + Replicate( "=", 60 ) + hb_eol() )
   OutStd( cTitle + hb_eol() )
   OutStd( Replicate( "=", 60 ) + hb_eol() )
RETURN

STATIC PROCEDURE sectionFoot( cNote )
   OutStd( "  -> " + cNote + hb_eol() )
RETURN

STATIC PROCEDURE check( cName, lOk )
   s_nTotal++
   IF lOk
      s_nPass++
      OutStd( "  PASS " + cName + hb_eol() )
   ELSE
      s_nFail++
      OutStd( "  FAIL " + cName + hb_eol() )
   ENDIF
RETURN

/* Build an encrypted employees table from scratch so each scene
 * starts from the same baseline.  The data file is encrypted
 * once; scenes 1 and 3 reuse it via USE ... PASSWORD. */
STATIC PROCEDURE buildEmployees( cTable )
   LOCAL aRows

   aRows := { ;
      { 1, "Maria Carrion",    "Manager",   82000, hb_SToD( "20200315" ) }, ;
      { 2, "Jordi Puig",       "Engineer",  65000, hb_SToD( "20210601" ) }, ;
      { 3, "Anna Bosch",       "Intern",    22000, hb_SToD( "20260901" ) } }

   DbfcdxexSetup( DATA_PASS )
   dbCreate( cTable, employeeStruct(), "DBFCDXEX" )
   USE ( cTable ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS SEED
   CDXEX_EncryptTable()
   AEval( aRows, {| r | dbAppend(), ;
                        FieldPut( 1, r[ 1 ] ), ;
                        FieldPut( 2, r[ 2 ] ), ;
                        FieldPut( 3, r[ 3 ] ), ;
                        FieldPut( 4, r[ 4 ] ), ;
                        FieldPut( 5, r[ 5 ] ) } )
   dbCommit()
   dbCloseArea()
   DbfcdxexSetup()
RETURN

/* Exercise: open, append one, replace salary twice, replace role,
 * close.  Same body in every scene so the sink is the only thing
 * that differs.  Returns row count after changes. */
STATIC FUNCTION runBusinessOps( cTable, bAuditBlock )
   LOCAL nAfter

   USE ( cTable ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS HR ;
        PASSWORD DATA_PASS WITH AUDIT bAuditBlock

   dbGoTo( 2 )
   REPLACE SALARY WITH 72000           // Jordi: raise below cap
   REPLACE ROLE   WITH "Senior Eng."

   dbGoTo( 1 )
   REPLACE SALARY WITH 120000          // Maria: raise above cap

   APPEND BLANK
   REPLACE ID     WITH 4
   REPLACE NAME   WITH "Lluis Mora"
   REPLACE ROLE   WITH "Director"
   REPLACE SALARY WITH 145000          // new hire above cap
   REPLACE HIRED  WITH Date()

   nAfter := RecCount()
   dbCloseArea()
RETURN nAfter

/* -------------------------------------------------------------
 * Scene 1 - encrypted DBF sink
 * -------------------------------------------------------------
 * Production shape: separate password for data and for audit,
 * trigger filters SALARY changes only.  Afterwards we re-open
 * the audit.dbf (encrypted) and count PUTVALUE rows. */
STATIC PROCEDURE sceneDbfSink( cTable )
   LOCAL cAudit := dataPath( "audit.dbf" )
   LOCAL bOnlySalary := {| h | h[ "field" ] == "SALARY" }
   LOCAL nAuditRows, nAfter, nPutValue

   sectionHead( "Scene 1 - DBF sink (encrypted audit.dbf)" )

   buildEmployees( cTable )
   CDXEx_InitAudit( "DBF", cAudit, { "password" => AUDIT_PASS } )
   CDXEx_AuditUser( "maria", "hr-terminal-1" )

   nAfter := runBusinessOps( cTable, bOnlySalary )

   CDXEx_Audit( cTable, NIL )
   CDXEx_InitAudit( .F. )

   DbfcdxexSetup( AUDIT_PASS )
   USE ( cAudit ) VIA "DBFCDXEX" SHARED NEW ALIAS ACHK
   nAuditRows := RecCount()
   nPutValue  := countAuditCmd( "PUTVALUE" )
   dbCloseArea()
   DbfcdxexSetup()

   sectionFoot( "employees after: " + hb_NToS( nAfter ) + ;
                " rows; audit.dbf rows: " + hb_NToS( nAuditRows ) + ;
                " (SALARY-only trigger)" )

   check( "S1 employees has 4 rows after append",      nAfter == 4 )
   check( "S1 encrypted audit.dbf has 6 rows total",   nAuditRows == 6 )
   check( "S1 exactly 3 PUTVALUE events (SALARY only)",nPutValue == 3 )
RETURN

/* Count audit rows whose CMD field matches the given command on
 * the currently selected work area.  Used by scene 1 to validate
 * that the SALARY-only trigger filtered out ROLE/NAME/HIRED. */
STATIC FUNCTION countAuditCmd( cCmd )
   LOCAL n := 0
   dbGoTop()
   DO WHILE ! Eof()
      IF RTrim( FieldGet( FieldPos( "CMD" ) ) ) == cCmd
         n++
      ENDIF
      dbSkip()
   ENDDO
RETURN n

/* -------------------------------------------------------------
 * Scene 2 - FILE sink
 * -------------------------------------------------------------
 * Ops/debug: readable TSV.  The trigger passes everything so we
 * also capture ROLE changes.  Warning: the log is plaintext. */
STATIC PROCEDURE sceneFileSink( cTable )
   LOCAL cLog := dataPath( "audit.log" )
   LOCAL cTail, nLines, nPutValue

   sectionHead( "Scene 2 - FILE sink (TSV log)" )

   IF File( cLog )
      FErase( cLog )
   ENDIF

   buildEmployees( cTable )
   CDXEx_InitAudit( "FILE", cLog )
   CDXEx_AuditUser( "jordi", "ops-shell" )

   runBusinessOps( cTable, NIL )   // NIL -> audit all fields

   CDXEx_Audit( cTable, NIL )
   CDXEx_InitAudit( .F. )

   cTail     := hb_MemoRead( cLog )
   nLines    := countLines( cTail )
   nPutValue := countTsvCmd( cTail, "PUTVALUE" )

   OutStd( "  tail of " + cLog + ":" + hb_eol() )
   OutStd( lastLines( cTail, 3 ) )

   sectionFoot( "audit.log lines: " + hb_NToS( nLines ) + ;
                " (no trigger -> every change recorded)" )

   check( "S2 audit.log has 11 lines total",          nLines == 11 )
   check( "S2 8 PUTVALUE lines (all fields recorded)",nPutValue == 8 )
   check( "S2 audit.log exists and is plaintext",     File( cLog ) .AND. ;
                                                      ! Empty( cTail ) )
RETURN

/* Count TSV lines whose 4th tab-separated column equals cCmd.
 * Fields are: timestamp TAB table TAB recno TAB cmd TAB field TAB ... */
STATIC FUNCTION countTsvCmd( cText, cCmd )
   LOCAL aLines := hb_ATokens( cText, Chr( 10 ) )
   LOCAL aFields, cLine, n := 0

   FOR EACH cLine IN aLines
      IF ! Empty( cLine )
         aFields := hb_ATokens( cLine, Chr( 9 ) )
         IF Len( aFields ) >= 4 .AND. aFields[ 4 ] == cCmd
            n++
         ENDIF
      ENDIF
   NEXT
RETURN n

/* -------------------------------------------------------------
 * Scene 3 - USER sink
 * -------------------------------------------------------------
 * Real-time: codeblock fires inline.  We print an ALERT for any
 * salary change above the cap and store the event for the tally. */
STATIC PROCEDURE sceneUserSink( cTable )
   LOCAL nAlerts := 0
   LOCAL bSink

   sectionHead( "Scene 3 - USER sink (live codeblock)" )

   buildEmployees( cTable )
   s_aLive := {}
   bSink := {| h | AAdd( s_aLive, hb_HClone( h ) ), ;
                   iif( h[ "cmd" ] == "PUTVALUE" .AND. ;
                        h[ "field" ] == "SALARY" .AND. ;
                        HB_ISNUMERIC( h[ "new" ] ) .AND. ;
                        h[ "new" ] >= SALARY_CAP, ;
                        ( nAlerts++, printAlert( h ) ), ;
                        NIL ) }

   CDXEx_InitAudit( "USER", bSink )
   CDXEx_AuditUser( "anna", "qa-laptop" )

   runBusinessOps( cTable, {| h | h[ "cmd" ] != "GETVALUE" } )

   CDXEx_Audit( cTable, NIL )
   CDXEx_InitAudit( .F. )

   sectionFoot( "events delivered: " + hb_NToS( Len( s_aLive ) ) + ;
                " | salary alerts (>= " + hb_NToS( SALARY_CAP ) + "): " + ;
                hb_NToS( nAlerts ) )

   check( "S3 USER sink received 11 events",            Len( s_aLive ) == 11 )
   check( "S3 2 salary alerts fired (Maria + Lluis)",   nAlerts == 2 )
   check( "S3 every event carries user='anna'",         liveAllUserIs( "anna" ) )
RETURN

STATIC FUNCTION liveAllUserIs( cUser )
   LOCAL h
   FOR EACH h IN s_aLive
      IF AllTrim( h[ "user" ] ) != cUser
         RETURN .F.
      ENDIF
   NEXT
RETURN .T.

STATIC PROCEDURE printAlert( h )
   OutStd( "  ALERT " + PadR( AllTrim( h[ "alias" ] ), 6 ) + ;
           " recno=" + hb_NToS( h[ "recno" ] ) + ;
           " SALARY " + Transform( h[ "old" ], "999,999" ) + ;
           " -> " + Transform( h[ "new" ], "999,999" ) + ;
           " by " + AllTrim( h[ "user" ] ) + hb_eol() )
RETURN

/* ------- text helpers for the FILE sink preview ------------- */

STATIC FUNCTION countLines( cText )
   LOCAL n := 0, i
   FOR i := 1 TO Len( cText )
      IF SubStr( cText, i, 1 ) == Chr( 10 )
         n++
      ENDIF
   NEXT
RETURN n

STATIC FUNCTION lastLines( cText, nWanted )
   LOCAL aLines := hb_ATokens( cText, Chr( 10 ) )
   LOCAL n := Len( aLines )
   LOCAL s := "", i

   /* Trailing NL leaves an empty token; skip it. */
   IF n > 0 .AND. Empty( aLines[ n ] )
      n--
   ENDIF
   FOR i := Max( 1, n - nWanted + 1 ) TO n
      s += "    " + aLines[ i ] + hb_eol()
   NEXT
RETURN s

/* ------- browser over the encrypted audit.dbf --------------- */

STATIC PROCEDURE browseAudit( cAudit )
   DbfcdxexSetup( AUDIT_PASS )
   USE ( cAudit ) VIA "DBFCDXEX" SHARED NEW ALIAS AUDIT
   SET( _SET_CANCEL, .F. )
   cls
   Browse()
   dbCloseArea()
   DbfcdxexSetup()
RETURN

/* ------- entry point --------------------------------------- */

PROCEDURE Main()
   LOCAL cTable
   LOCAL lAuto := .F.
   LOCAL i

   ErrorBlock( {| e | Break( e ) } )

   FOR i := 1 TO hb_argc()
      IF Lower( hb_argv( i ) ) == "--auto" .OR. ;
         Lower( hb_argv( i ) ) == "/auto"
         lAuto := .T.
         EXIT
      ENDIF
   NEXT

   s_cDir := "sample18_data"
   IF hb_DirExists( s_cDir )
      hb_DirRemoveAll( s_cDir )
   ENDIF
   hb_DirCreate( s_cDir )

   cTable := dataPath( "employees" )

   IF ! lAuto
      cls
   ENDIF

   OutStd( "DBFCDXEX 2.0 - sample18: WITH AUDIT real-world" + hb_eol() )
   OutStd( "Data table : " + cTable + ".dbf (encrypted)" + hb_eol() )
   OutStd( "Work dir   : " + s_cDir + hb_eol() )
   IF lAuto
      OutStd( "Mode       : --auto (no interactive Browse)" + hb_eol() )
   ENDIF

   sceneDbfSink(  cTable )
   sceneFileSink( cTable )
   sceneUserSink( cTable )

   OutStd( hb_eol() + "Tests: " + hb_NToS( s_nTotal ) + " total | " + ;
           hb_NToS( s_nPass ) + " passed | " + ;
           hb_NToS( s_nFail ) + " failed" + hb_eol() )

   IF ! lAuto
      OutStd( hb_eol() + "Opening Browse() on " + dataPath( "audit.dbf" ) + ;
              "  (press ESC to exit)" + hb_eol() )
      inkey(0)
      browseAudit( dataPath( "audit.dbf" ) )
   ENDIF

   OutStd( hb_eol() + "Done. Work dir kept: " + s_cDir + hb_ps() + hb_eol() )
RETURN
