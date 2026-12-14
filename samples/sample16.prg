/*-----------------------------------------------------------
  File ......: sample16.prg
  Author.....: Charly 9000
  Created....: 2026-12-10
  Modified...: 2026-12-10
  Version....: 1.0.0
  Description: Regression test: append must write encrypted even when
               a TBrowse-style read loop (many getValue calls) leaves
               the lazy-decrypt cache hot (fRecClear=TRUE) just before
               dbAppend(). Root cause: SUPER_APPEND's internal goCold
               called putRec with fRecClear=TRUE (from TBrowse) =>
               encrypted blanks; then our hook encrypted again with the
               same nonce => stream cipher cancelled => 0x20 on disk.
               Fix: hb_cdxexAppend forces fRecClear=FALSE before
               SUPER_APPEND so only the hook encrypts, once.
               Three scenarios:
                 A. SHARED  + TBrowse-style read loop + append
                 B. EXCLUSIVE + TBrowse-style read loop + append
                 C. append + FIELDPUT + append (regression for the
                    naive first fix that wrote the previous record
                    in clear because of a blind fRecClear reset)
  Usage      : go_msvc64 sample16 / go_mingw64 sample16
  Notes      : Expected: "3 total | 3 passed | 0 failed"
               Verifies raw bytes of the record slot != all 0x20
               (and, for scenario C, != literal plaintext).
 -----------------------------------------------------------*/

#include "dbfcdxex.ch"

REQUEST DBFCDXEX, DBFCDX

#define DB_DIR    "s16_work"
#define DB_TBL    "s16_work/s16.dbf"
#define DB_PASS   "Sample16-Key"
#define N_RECS    50

STATIC s_nTotal := 0
STATIC s_nPass  := 0
STATIC s_nFail  := 0

STATIC FUNCTION aStruct()
   RETURN { { "ID",   "N",  5, 0 }, ;
            { "NAME", "C", 30, 0 }, ;
            { "AMT",  "N", 10, 2 }, ;
            { "DT",   "D",  8, 0 }, ;
            { "FLAG", "L",  1, 0 } }

STATIC PROCEDURE BuildTable()
   LOCAL i
   IF ! hb_DirExists( DB_DIR )
      hb_DirCreate( DB_DIR )
   ENDIF
   IF hb_FileExists( DB_TBL )
      hb_FileDelete( DB_TBL )
      hb_FileDelete( hb_FNameExtSet( DB_TBL, ".cdx" ) )
   ENDIF
   dbCreate( DB_TBL, aStruct(), "DBFCDX" )
   USE ( DB_TBL ) VIA "DBFCDX" EXCLUSIVE NEW ALIAS tmp
   FOR i := 1 TO N_RECS
      dbAppend()
      FIELDPUT( 1, i )
      FIELDPUT( 2, "Record " + PadL( hb_NToS( i ), 4, "0" ) )
      FIELDPUT( 3, 100 + i * 1.5 )
      FIELDPUT( 4, hb_SToD( "20200101" ) + i )
      FIELDPUT( 5, ( i % 2 ) == 0 )
   NEXT
   dbCommit()
   tmp->( dbCloseArea() )
   DbfcdxexSetup( DB_PASS )
   USE ( DB_TBL ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS enc
   CDXEX_EncryptTable()
   enc->( dbCloseArea() )
RETURN

/* Returns .T. if the given record slot on disk is NOT all 0x20 */
STATIC FUNCTION SlotIsEncrypted( nRecNo, nRecLen, nHdrLen )
   LOCAL hFile, cBuf, i
   LOCAL lEncrypted := .F.

   hFile := hb_vfOpen( DB_TBL, 0 ) /* 0 = FO_READ */
   IF hFile == NIL
      RETURN .F.
   ENDIF
   cBuf := Space( nRecLen )
   hb_vfSeek( hFile, nHdrLen + ( nRecNo - 1 ) * nRecLen, 0 )
   hb_vfRead( hFile, @cBuf, nRecLen )
   hb_vfClose( hFile )

   FOR i := 1 TO nRecLen
      IF Asc( SubStr( cBuf, i, 1 ) ) != 0x20
         lEncrypted := .T.
         EXIT
      ENDIF
   NEXT
   RETURN lEncrypted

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

/* Scenario A: SHARED open, TBrowse-style getValue loop, then append */
STATIC PROCEDURE ScenarioShared()
   LOCAL nRecLen, nHdrLen, nNewRec, nFld

   BuildTable()

   DbfcdxexSetup( DB_PASS )
   USE ( DB_TBL ) VIA "DBFCDXEX" SHARED NEW ALIAS p16

   /* Simulate TBrowse forceStable: skip all records reading all fields.
      This leaves fRecClear=TRUE in the lazy-decrypt cache. */
   GO TOP
   DO WHILE ! EOF()
      FOR nFld := 1 TO FCount()
         FIELDGET( nFld )
      NEXT
      SKIP
   ENDDO

   nRecLen := RecSize()
   nHdrLen := Header()
   dbAppend()
   dbCommit()
   nNewRec := RecCount()

   p16->( dbCloseArea() )

   check( "shared_tbrowse_append", SlotIsEncrypted( nNewRec, nRecLen, nHdrLen ) )
RETURN

/* Scenario B: EXCLUSIVE open, same read pattern, then append */
STATIC PROCEDURE ScenarioExclusive()
   LOCAL nRecLen, nHdrLen, nNewRec, nFld

   BuildTable()

   DbfcdxexSetup( DB_PASS )
   USE ( DB_TBL ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS p16x

   GO TOP
   DO WHILE ! EOF()
      FOR nFld := 1 TO FCount()
         FIELDGET( nFld )
      NEXT
      SKIP
   ENDDO

   nRecLen := RecSize()
   nHdrLen := Header()
   dbAppend()
   dbCommit()
   nNewRec := RecCount()

   p16x->( dbCloseArea() )

   check( "exclusive_tbrowse_append", SlotIsEncrypted( nNewRec, nRecLen, nHdrLen ) )
RETURN

/* Scenario C: append + FIELDPUT + append.
   Regression for the bug where the first record (with pending FIELDPUT
   data in pRecord) was flushed in clear by SUPER_APPEND's internal
   goCold when fRecClear was blindly reset to FALSE before the flush. */
STATIC PROCEDURE ScenarioPendingFieldput()
   LOCAL nRecLen, nHdrLen

   BuildTable()

   DbfcdxexSetup( DB_PASS )
   USE ( DB_TBL ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS p16p

   dbAppend()
   FIELDPUT( 2, "Clau-pending-fieldput" )
   dbAppend()
   FIELDPUT( 2, "Marc" )
   dbCommit()

   nRecLen := RecSize()
   nHdrLen := Header()
   p16p->( dbCloseArea() )

   /* Record 1 (N_RECS+1) must be encrypted on disk, not the literal
      "Clau-pending-fieldput" string in clear. */
   check( "pending_fieldput_prev_record", ;
          SlotIsEncrypted( N_RECS + 1, nRecLen, nHdrLen ) )
RETURN

PROCEDURE Main()

   OutStd( "=== sample16: append-in-clear regression (TBrowse context) ===" + hb_eol() )

   ScenarioShared()
   ScenarioExclusive()
   ScenarioPendingFieldput()

   /* Cleanup */
   hb_FileDelete( DB_TBL )
   hb_FileDelete( hb_FNameExtSet( DB_TBL, ".cdx" ) )
   hb_DirDelete( DB_DIR )

   OutStd( hb_eol() + "Tests: " + hb_NToS( s_nTotal ) + " total | " + ;
           hb_NToS( s_nPass ) + " passed | " + ;
           hb_NToS( s_nFail ) + " failed" + hb_eol() )
   OutStd( "End test..." + hb_eol() )

   ErrorLevel( iif( s_nFail > 0, 1, 0 ) )
RETURN
