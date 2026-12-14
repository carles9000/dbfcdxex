/*-----------------------------------------------------------
  File ......: sample12.prg
  Author.....: Charly 9000
  Created....: 2026-12-08
  Modified...: 2026-12-08
  Version....: 1.0.0
  Description: Fase 4 defensive-error regression. Each case was
               previously SILENT (data corruption or clear-leak)
               and is now expected to raise a Harbour error.
  Usage      : go_msvc64 sample12
  Notes      : Expected output: "7 total | 7 passed | 0 failed".
               Test case for the retired "unknown engine" check (v1.0
               removed the engine argument) is replaced by an
               "USE ... PASSWORD" roundtrip that exercises
               dbfcdxex.ch + DbfcdxexSetPendingPass.
               Test #7 covers the ADS-like "Invalid password"
               detection added in v1.0.
 -----------------------------------------------------------*/

#include "dbfcdxex.ch"

REQUEST DBFCDXEX, DBFCDX, DBFFPT
REQUEST FIELDGET, FIELDPUT

#define DB_FILE   "t_p4.dbf"
#define DB_PLAIN  "t_p4_plano.dbf"
#define DB_COPY   "t_p4_copy.dbf"
#define DB_PASS   "DefensiveP4"
#define DB_PASS2  "OtherKey-9"

STATIC s_nTotal := 0
STATIC s_nPass  := 0
STATIC s_nFail  := 0

STATIC PROCEDURE check( cName, lExpect )
   s_nTotal++
   IF lExpect
      s_nPass++
      OutStd( "PASS " + cName + hb_eol() )
   ELSE
      s_nFail++
      OutStd( "FAIL " + cName + hb_eol() )
   ENDIF
RETURN

/* Run bBlock, return .T. if it raised any Harbour runtime error */
STATIC FUNCTION raises( bBlock )
   LOCAL ob, lErr := .F.
   ob := ErrorBlock( {| x | Break( x ) } )
   BEGIN SEQUENCE
      Eval( bBlock )
   RECOVER
      lErr := .T.
   END SEQUENCE
   ErrorBlock( ob )
RETURN lErr

STATIC FUNCTION aStruct()
   RETURN { { "ID", "N", 4, 0 }, ;
            { "NM", "C", 20, 0 }, ;
            { "MM", "M", 10, 0 } }

STATIC PROCEDURE cleanup()
   LOCAL aExt := { ".dbf", ".fpt", ".cdx" }
   LOCAL c, f
   FOR EACH f IN { DB_FILE, DB_PLAIN, DB_COPY }
      FOR EACH c IN aExt
         IF hb_FileExists( hb_FNameExtSet( f, c ) )
            FERASE( hb_FNameExtSet( f, c ) )
         ENDIF
      NEXT
   NEXT
RETURN

STATIC PROCEDURE buildEncryptedDB()
   /* side-effect: creates DB_FILE encrypted with 3 records + one memo */
   DbfcdxexSetup( DB_PASS )
   dbCreate( DB_FILE, aStruct(), "DBFCDXEX", .T., "t_p4" )
   t_p4->( dbAppend() ) ; t_p4->ID := 1 ; t_p4->NM := "Uno"  ; t_p4->MM := "memo-uno"
   t_p4->( dbAppend() ) ; t_p4->ID := 2 ; t_p4->NM := "Dos"  ; t_p4->MM := "memo-dos"
   t_p4->( dbAppend() ) ; t_p4->ID := 3 ; t_p4->NM := "Tres" ; t_p4->MM := "memo-tres"
   t_p4->( dbCloseArea() )
RETURN

PROCEDURE Main()

   OutStd( "=== Fase 4 defensive test ===" + hb_eol() )

   cleanup()

   /* ---------- Test 1: PACK on encrypted table succeeds (Sprint 2)
      Previously refused with error 2010; now decrypts-all, compacts,
      re-encrypts with a fresh salt.  Smoke-check: no error, record
      count preserved (no deletions in buildEncryptedDB), table still
      readable after close+reopen with the same password. --------- */
   buildEncryptedDB()
   DbfcdxexSetup( DB_PASS )
   USE ( DB_FILE ) VIA "DBFCDXEX" EXCLUSIVE NEW
   check( "PACK on encrypted table succeeds (Sprint 2)", ;
          ! raises( {|| __dbPack() } ) .AND. RecCount() == 3 )
   USE
   DbfcdxexSetup( DB_PASS )
   USE ( DB_FILE ) VIA "DBFCDXEX" EXCLUSIVE NEW
   dbGoTo( 2 )
   check( "PACK leaves data readable (rec 2 NM='Dos')", ;
          AllTrim( FIELDGET( 2 ) ) == "Dos" )
   USE
   cleanup()

   /* ---------- Test 2: DbfcdxexSetup with empty password --------- */
   check( "DbfcdxexSetup empty password raises", ;
          raises( {|| DbfcdxexSetup( "" ) } ) )

   /* ---------- Test 3: COPY TO plain destination ----------------- */
   buildEncryptedDB()
   DbfcdxexSetup( DB_PASS )
   USE ( DB_FILE ) VIA "DBFCDXEX" EXCLUSIVE NEW
   check( "COPY TO plain target raises", ;
          raises( {|| __dbCopy( DB_PLAIN, , , , , , , "DBFCDX" ) } ) )
   USE
   cleanup()

   /* ---------- Test 4: REPLACE memo with array -------------------- */
   buildEncryptedDB()
   DbfcdxexSetup( DB_PASS )
   USE ( DB_FILE ) VIA "DBFCDXEX" EXCLUSIVE NEW
   t_p4->( dbGoTop() )
   check( "REPLACE memo with array raises", ;
          raises( {|| t_p4->MM := { 1, 2, 3 } } ) )
   USE
   cleanup()

   /* ---------- Test 5: COPY TO encrypted-to-encrypted roundtrip --- */
   buildEncryptedDB()
   DbfcdxexSetup( DB_PASS )
   USE ( DB_FILE ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS src
   DbfcdxexSetup( DB_PASS )
   __dbCopy( DB_COPY, , , , , , , "DBFCDXEX" )
   src->( dbCloseArea() )

   DbfcdxexSetup( DB_PASS )
   USE ( DB_COPY ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS cp
   check( "COPY TO encrypted dest is readable (3 records roundtrip)", ;
          cp->( RecCount() ) == 3 .AND. ;
          cp->( dbGoTo( 2 ), AllTrim( cp->NM ) ) == "Dos" .AND. ;
          cp->( dbGoTo( 3 ), AllTrim( cp->MM ) ) == "memo-tres" )
   cp->( dbCloseArea() )
   cleanup()

   /* ---------- Test 6: USE ... PASSWORD per-table override -------- */
   /* Create a table keyed with DB_PASS2 while the general password is
    * DB_PASS.  Reopen using the USE ... PASSWORD clause and confirm the
    * record is readable.                                               */
   DbfcdxexSetup( DB_PASS )
   DbfcdxexSetPendingPass( DB_PASS2 )
   dbCreate( DB_FILE, aStruct(), "DBFCDXEX", .T., "t_p4" )
   t_p4->( dbAppend() ) ; t_p4->ID := 7 ; t_p4->NM := "Seven"
   t_p4->( dbCloseArea() )

   USE ( DB_FILE ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS pp PASSWORD DB_PASS2
   check( "USE ... PASSWORD overrides general key", ;
          pp->( RecCount() ) == 1 .AND. ;
          AllTrim( pp->NM ) == "Seven" )
   pp->( dbCloseArea() )
   cleanup()

   /* ---------- Test 7: USE with wrong password raises ------------- */
   /* Build a table keyed with DB_PASS, then try to open it with DB_PASS2.
    * The deletion-flag sanity check in hb_cdxexOpen must reject the key
    * and raise "Invalid password" instead of opening with garbled data.*/
   buildEncryptedDB()
   DbfcdxexSetup( DB_PASS2 )
   check( "USE with wrong password raises Invalid password", ;
          raises( {|| dbUseArea( .T., "DBFCDXEX", DB_FILE, "bad", .T. ) } ) )
   IF Select( "bad" ) > 0
      bad->( dbCloseArea() )
   ENDIF
   cleanup()

   OutStd( hb_eol() + ;
           "Tests: " + hb_NToS( s_nTotal ) + " total | " + ;
           hb_NToS( s_nPass ) + " passed | " + ;
           hb_NToS( s_nFail ) + " failed" + hb_eol() )
   OutStd( "End test..." + hb_eol() )

   ErrorLevel( iif( s_nFail > 0, 1, 0 ) )
RETURN
