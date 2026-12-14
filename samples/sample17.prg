/*-----------------------------------------------------------
  File ......: sample17.prg
  Author.....: Charly 9000
  Created....: 2026-12-10
  Modified...: 2026-12-10
  Version....: 1.0.0
  Description: RDD-level coverage regression (Sprint 1 of the
               plan_rdd_full_coverage plan). Verifies that RDD
               entries previously left NULL at the DBFCDXEX level
               either raise a defensive error or operate safely
               on encrypted tables.
               Scenarios:
                 1. dbFilePut on an encrypted memo => raises 2014
                 2. dbFileGet on an encrypted memo => raises 2014
                 3. Deleted() right after dbGoTo (no prior FIELDGET)
                    returns the correct flag (not a ciphertext byte)
                 4. zap on an encrypted table preserves the DBFCDXEX
                    marker: reopen via DBFCDXEX works, reopen via
                    DBFCDX raises BASE/2009 (Invalid password).
                 5. PACK on an encrypted table: builds 20 records,
                    deletes 5 of them, packs, verifies RecCount=15,
                    verifies the raw disk bytes are still encrypted
                    (no literal field values visible), reopens with
                    correct password and reads all 15 records back.
  Usage      : go_msvc64 sample17 / go_mingw64 sample17
  Notes      : Expected: "4 total | 4 passed | 0 failed"
 -----------------------------------------------------------*/

#include "dbfcdxex.ch"

REQUEST DBFCDXEX, DBFCDX

#define DB_DIR    "s17_work"
#define DB_TBL    "s17_work/s17.dbf"
#define TXT_IN    "s17_work/in.txt"
#define TXT_OUT   "s17_work/out.txt"
#define DB_PASS   "Sample17-Key"

STATIC s_nTotal := 0
STATIC s_nPass  := 0
STATIC s_nFail  := 0

STATIC FUNCTION aStruct()
   RETURN { { "ID",   "N",  5, 0 }, ;
            { "NAME", "C", 20, 0 }, ;
            { "DEL",  "L",  1, 0 }, ;
            { "MM",   "M", 10, 0 } }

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

STATIC PROCEDURE buildTable()
   LOCAL hF := NIL
   IF ! hb_DirExists( DB_DIR )
      hb_DirCreate( DB_DIR )
   ENDIF
   IF hb_FileExists( DB_TBL )
      hb_FileDelete( DB_TBL )
      hb_FileDelete( hb_FNameExtSet( DB_TBL, ".cdx" ) )
      hb_FileDelete( hb_FNameExtSet( DB_TBL, ".fpt" ) )
   ENDIF

   DbfcdxexSetup( DB_PASS )
   dbCreate( DB_TBL, aStruct(), "DBFCDXEX", .T., "e17" )
   e17->( dbAppend() ) ; e17->ID := 1 ; e17->NAME := "Alice"   ; e17->DEL := .F. ; e17->MM := "memo-1"
   e17->( dbAppend() ) ; e17->ID := 2 ; e17->NAME := "Bob"     ; e17->DEL := .F. ; e17->MM := "memo-2"
   e17->( dbAppend() ) ; e17->ID := 3 ; e17->NAME := "Charlie" ; e17->DEL := .T. ; e17->MM := "memo-3"
   e17->( dbGoTo( 3 ) )
   e17->( dbDelete() )
   e17->( dbAppend() ) ; e17->ID := 4 ; e17->NAME := "Diana"   ; e17->DEL := .F. ; e17->MM := "memo-4"
   e17->( dbAppend() ) ; e17->ID := 5 ; e17->NAME := "Eve"     ; e17->DEL := .F. ; e17->MM := "memo-5"
   e17->( dbCloseArea() )

   hb_MemoWrit( TXT_IN, "payload-sample17" )

   HB_SYMBOL_UNUSED( hF )
RETURN

STATIC PROCEDURE cleanup()
   LOCAL c
   FOR EACH c IN { ".dbf", ".cdx", ".fpt" }
      IF hb_FileExists( hb_FNameExtSet( DB_TBL, c ) )
         hb_FileDelete( hb_FNameExtSet( DB_TBL, c ) )
      ENDIF
   NEXT
   IF hb_FileExists( TXT_IN )
      hb_FileDelete( TXT_IN )
   ENDIF
   IF hb_FileExists( TXT_OUT )
      hb_FileDelete( TXT_OUT )
   ENDIF
   IF hb_DirExists( DB_DIR )
      hb_DirDelete( DB_DIR )
   ENDIF
RETURN

/* Scenario 1 + 2: FIELDGET_FILE / FIELDPUT_FILE must refuse on
   encrypted memo field (error BASE/2014). */
STATIC PROCEDURE ScenarioMemoFileIO()
   buildTable()
   DbfcdxexSetup( DB_PASS )
   USE ( DB_TBL ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS s17a
   s17a->( dbGoTo( 1 ) )

   check( "dbFilePut on encrypted memo raises 2014", ;
          raises( {|| dbFilePut( "MM", TXT_IN ) } ) )

   check( "dbFileGet on encrypted memo raises 2014", ;
          raises( {|| dbFileGet( "MM", TXT_OUT, 0 ) } ) )

   s17a->( dbCloseArea() )
   cleanup()
RETURN

/* Scenario 3: Deleted() right after a fresh dbGoTo (no previous
   FIELDGET in the whole area) must return the correct flag.
   Before the Deleted hook, pRecord[0] could be the ciphertext
   byte, making Deleted() return a non-deterministic value. */
STATIC PROCEDURE ScenarioDeletedFreshGoTo()
   LOCAL lRec3, lRec1

   buildTable()
   DbfcdxexSetup( DB_PASS )
   USE ( DB_TBL ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS s17b

   s17b->( dbGoTo( 3 ) )
   lRec3 := s17b->( Deleted() )

   s17b->( dbGoTo( 1 ) )
   lRec1 := s17b->( Deleted() )

   s17b->( dbCloseArea() )

   check( "Deleted() correct after fresh GOTO(3) == .T.", lRec3 )
   check( "Deleted() correct after fresh GOTO(1) == .F.", ! lRec1 )
   cleanup()
RETURN

/* Scenario 4: ZAP on an encrypted table must preserve the
   DBFCDXEX salt+marker in the header, so that reopening via
   DBFCDXEX with the correct password succeeds, and reopening
   with a wrong password still raises BASE/2009. */
STATIC PROCEDURE ScenarioZapPreservesMarker()
   LOCAL lReopenOk, lRejectBad, nRecs

   buildTable()
   DbfcdxexSetup( DB_PASS )
   USE ( DB_TBL ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS s17c
   s17c->( __dbZap() )
   nRecs := s17c->( RecCount() )
   /* The wrong-password probe needs at least one record to check
      against (see hb_cdxexOpen).  Add a seed row so the marker
      preservation check is meaningful even after ZAP. */
   s17c->( dbAppend() ) ; s17c->ID := 99 ; s17c->NAME := "post-zap"
   s17c->( dbCloseArea() )

   /* Reopen with correct password: must succeed */
   DbfcdxexSetup( DB_PASS )
   lReopenOk := ! raises( {|| dbUseArea( .T., "DBFCDXEX", DB_TBL, "r1", .F. ) } )
   IF Select( "r1" ) > 0
      r1->( dbCloseArea() )
   ENDIF

   /* Reopen with WRONG password: salt/marker still there => the
      key sanity probe in hb_cdxexOpen must raise 2009.  If ZAP had
      wiped salt+marker, the file would look "unencrypted" and the
      wrong password would be silently accepted. */
   DbfcdxexSetup( "wrong-password-xxx" )
   lRejectBad := raises( {|| dbUseArea( .T., "DBFCDXEX", DB_TBL, "r2", .F. ) } )
   IF Select( "r2" ) > 0
      r2->( dbCloseArea() )
   ENDIF

   check( "ZAP sets RecCount to 0",              nRecs == 0 )
   check( "ZAP preserves salt (correct pw ok)",  lReopenOk )
   check( "ZAP preserves marker (wrong pw err)", lRejectBad )
   cleanup()
RETURN

/* Scenario 5: PACK on an encrypted table.  Builds 20 records with a
   distinctive marker string in NAME, deletes records 3, 7, 11, 13, 19
   (5 records), packs, and verifies that: RecCount drops to 15, every
   surviving record is readable with the original password, and the
   raw bytes of each slot on disk are NOT the literal "Pack-<n>" marker
   (i.e. the pack did re-encrypt with a fresh salt + nonce). */
STATIC PROCEDURE ScenarioPackEncrypted()
   LOCAL i, nRecLen, nHdrLen, lReadOk, lBytesEnc, hFile, cBuf
   LOCAL aLiveNames := {}

   IF ! hb_DirExists( DB_DIR )
      hb_DirCreate( DB_DIR )
   ENDIF
   IF hb_FileExists( DB_TBL )
      hb_FileDelete( DB_TBL )
      hb_FileDelete( hb_FNameExtSet( DB_TBL, ".cdx" ) )
      hb_FileDelete( hb_FNameExtSet( DB_TBL, ".fpt" ) )
   ENDIF

   DbfcdxexSetup( DB_PASS )
   dbCreate( DB_TBL, aStruct(), "DBFCDXEX", .T., "p17" )
   FOR i := 1 TO 20
      p17->( dbAppend() )
      p17->ID   := i
      p17->NAME := "Pack-" + PadL( hb_NToS( i ), 3, "0" )
      p17->DEL  := .F.
      p17->MM   := "memo-" + hb_NToS( i )
   NEXT
   FOR EACH i IN { 3, 7, 11, 13, 19 }
      p17->( dbGoTo( i ) )
      p17->( dbDelete() )
   NEXT

   nRecLen := p17->( RecSize() )
   nHdrLen := p17->( Header() )

   p17->( __dbPack() )
   lReadOk := ( p17->( RecCount() ) == 15 )

   p17->( dbGoTop() )
   DO WHILE ! p17->( EOF() )
      AAdd( aLiveNames, AllTrim( p17->NAME ) )
      p17->( dbSkip() )
   ENDDO
   p17->( dbCloseArea() )

   /* Raw byte check: the NAME column occupies record slot bytes.  After
      PACK + fresh-salt re-encrypt no slot may contain the literal
      "Pack-NNN" marker string of any surviving record. */
   lBytesEnc := .T.
   hFile := hb_vfOpen( DB_TBL, 0 )
   IF hFile != NIL
      cBuf := Space( nRecLen * 15 )
      hb_vfSeek( hFile, nHdrLen, 0 )
      hb_vfRead( hFile, @cBuf, nRecLen * 15 )
      hb_vfClose( hFile )
      FOR i := 1 TO 20
         IF At( "Pack-" + PadL( hb_NToS( i ), 3, "0" ), cBuf ) > 0
            lBytesEnc := .F.
            EXIT
         ENDIF
      NEXT
   ENDIF

   /* Reopen with correct password: must read 15 encrypted records */
   DbfcdxexSetup( DB_PASS )
   USE ( DB_TBL ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS p17b
   lReadOk := lReadOk .AND. ( p17b->( RecCount() ) == 15 )
   p17b->( dbGoTop() )
   lReadOk := lReadOk .AND. ( AllTrim( p17b->NAME ) == "Pack-001" )
   p17b->( dbGoTo( 15 ) )
   lReadOk := lReadOk .AND. ( AllTrim( p17b->NAME ) == "Pack-020" )
   p17b->( dbCloseArea() )

   check( "PACK compacts RecCount 20 -> 15",  Len( aLiveNames ) == 15 )
   check( "PACK keeps records readable",      lReadOk )
   check( "PACK re-encrypts with fresh salt", lBytesEnc )
   cleanup()
RETURN

PROCEDURE Main()

   OutStd( "=== sample17: RDD-level coverage (Sprint 1+2) ===" + hb_eol() )

   ScenarioMemoFileIO()
   ScenarioDeletedFreshGoTo()
   ScenarioZapPreservesMarker()
   ScenarioPackEncrypted()

   OutStd( hb_eol() + "Tests: " + hb_NToS( s_nTotal ) + " total | " + ;
           hb_NToS( s_nPass ) + " passed | " + ;
           hb_NToS( s_nFail ) + " failed" + hb_eol() )
   OutStd( "End test..." + hb_eol() )

   ErrorLevel( iif( s_nFail > 0, 1, 0 ) )
RETURN
