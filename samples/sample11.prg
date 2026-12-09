/*-----------------------------------------------------------
  File ......: sample11.prg
  Author.....: Charly 9000
  Created....: 2026-12-08
  Modified...: 2026-12-08
  Version....: 1.1.0
  Description: Regression for audit v4b t17/t21/t26.  All three
               cases exercise the DBF DBTF_PUTREC fast-path on a
               schema WITHOUT a memo field (same-RDD encrypted copy):
                 t17/t21 - COPY TO encrypted->encrypted
                 t26     - SORT TO encrypted->encrypted
               Before the hb_cdxexTrans/TransRec DBTF_PUTREC strip,
               the destination contained double-encrypted ciphertext
               and the v4 probe rejected reopen with 2009.
  Usage      : go_msvc64 sample11
  Notes      : Expected: "5 total | 5 passed | 0 failed".
               Instinct auditor (2026-12-08) raised t26 after the
               initial fix; the strip also tanca SORT TO, this test
               locks in both paths.
 -----------------------------------------------------------*/

#include "dbfcdxex.ch"

REQUEST DBFCDXEX, DBFCDX, DBFFPT

#define DB_SRC    "t_cpn_src.dbf"
#define DB_DST    "t_cpn_dst.dbf"
#define DB_SRT    "t_cpn_srt.dbf"
#define DB_PASS   "SameKey-7"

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

STATIC FUNCTION aStructNoMemo()
   RETURN { { "ID", "N",  4, 0 }, ;
            { "NM", "C", 20, 0 }, ;
            { "DT", "D",  8, 0 }, ;
            { "OK", "L",  1, 0 } }

STATIC PROCEDURE cleanup()
   LOCAL aExt := { ".dbf", ".cdx" }
   LOCAL c, f
   FOR EACH f IN { DB_SRC, DB_DST, DB_SRT }
      FOR EACH c IN aExt
         IF hb_FileExists( hb_FNameExtSet( f, c ) )
            FERASE( hb_FNameExtSet( f, c ) )
         ENDIF
      NEXT
   NEXT
RETURN

PROCEDURE Main()

   LOCAL oError
   LOCAL oOldEB
   LOCAL lCopyRaised := .F.
   LOCAL lReopenOk   := .F.
   LOCAL lDataOk     := .F.
   LOCAL lSortRaised := .F.
   LOCAL lSortOpenOk := .F.
   LOCAL lSortDataOk := .F.

   OutStd( "=== t17/t21/t26 regression (encrypted->encrypted, no memo) ===" + hb_eol() )
   OutStd( "Audit v4b + Instinct 2026-12-08" + hb_eol() + hb_eol() )

   cleanup()

   /* ---------- Build source: 5 records, no memo ------------------ */
   DbfcdxexSetup( DB_PASS )
   dbCreate( DB_SRC, aStructNoMemo(), "DBFCDXEX", .T., "src" )
   src->( dbAppend() )
   src->ID := 1 ; src->NM := "Uno"    ; src->DT := hb_SToD( "20261208" ) ; src->OK := .T.
   src->( dbAppend() )
   src->ID := 2 ; src->NM := "Dos"    ; src->DT := hb_SToD( "20261207" ) ; src->OK := .F.
   src->( dbAppend() )
   src->ID := 3 ; src->NM := "Tres"   ; src->DT := hb_SToD( "20261206" ) ; src->OK := .T.
   src->( dbAppend() )
   src->ID := 4 ; src->NM := "Quatre" ; src->DT := hb_SToD( "20261205" ) ; src->OK := .F.
   src->( dbAppend() )
   src->ID := 5 ; src->NM := "Cinc"   ; src->DT := hb_SToD( "20261204" ) ; src->OK := .T.
   src->( dbCloseArea() )

   /* ---------- COPY TO encrypted dest, same password ------------- */
   DbfcdxexSetup( DB_PASS )
   USE ( DB_SRC ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS src

   DbfcdxexSetup( DB_PASS )
   oOldEB := ErrorBlock( {| x | Break( x ) } )
   BEGIN SEQUENCE
      __dbCopy( DB_DST, , , , , , , "DBFCDXEX" )
   RECOVER USING oError
      lCopyRaised := .T.
      OutStd( "COPY raised: " + oError:description + hb_eol() )
   END SEQUENCE
   ErrorBlock( oOldEB )
   src->( dbCloseArea() )

   check( "COPY TO encrypted->encrypted (no memo) does not raise", ;
          ! lCopyRaised )

   /* ---------- Reopen destination with same password ------------- */
   DbfcdxexSetup( DB_PASS )
   oOldEB := ErrorBlock( {| x | Break( x ) } )
   BEGIN SEQUENCE
      USE ( DB_DST ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS dst
      lReopenOk := .T.
   RECOVER USING oError
      OutStd( "REOPEN raised: " + oError:description + hb_eol() )
   END SEQUENCE
   ErrorBlock( oOldEB )

   check( "Destination reopens cleanly (no 2009)", lReopenOk )

   IF lReopenOk
      lDataOk := dst->( RecCount() ) == 5 .AND. ;
                 dst->( dbGoTo( 1 ), AllTrim( dst->NM ) ) == "Uno"    .AND. ;
                 dst->( dbGoTo( 2 ), AllTrim( dst->NM ) ) == "Dos"    .AND. ;
                 dst->( dbGoTo( 3 ), AllTrim( dst->NM ) ) == "Tres"   .AND. ;
                 dst->( dbGoTo( 4 ), AllTrim( dst->NM ) ) == "Quatre" .AND. ;
                 dst->( dbGoTo( 5 ), AllTrim( dst->NM ) ) == "Cinc"   .AND. ;
                 dst->( dbGoTo( 1 ), dst->ID ) == 1 .AND. ;
                 dst->( dbGoTo( 5 ), dst->ID ) == 5 .AND. ;
                 dst->( dbGoTo( 1 ), dst->OK ) == .T. .AND. ;
                 dst->( dbGoTo( 2 ), dst->OK ) == .F.
      dst->( dbCloseArea() )
   ENDIF

   check( "Destination content matches source (5 recs, all fields)", lDataOk )

   /* ---------- t26: SORT TO encrypted->encrypted ON NM ------------ */
   /* Same DBTF_PUTREC fast-path as COPY TO; before the strip the
    * sorted destination was equally unreadable.  Expected order by NM:
    *   Cinc(5) < Dos(2) < Quatre(4) < Tres(3) < Uno(1)                */
   DbfcdxexSetup( DB_PASS )
   USE ( DB_SRC ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS src

   DbfcdxexSetup( DB_PASS )
   oOldEB := ErrorBlock( {| x | Break( x ) } )
   BEGIN SEQUENCE
      src->( __dbSort( DB_SRT, { "NM/A" }, , , , , , "DBFCDXEX" ) )
   RECOVER USING oError
      lSortRaised := .T.
      OutStd( "SORT raised: " + oError:description + hb_eol() )
   END SEQUENCE
   ErrorBlock( oOldEB )
   src->( dbCloseArea() )

   check( "SORT TO encrypted->encrypted (no memo) does not raise", ;
          ! lSortRaised )

   DbfcdxexSetup( DB_PASS )
   oOldEB := ErrorBlock( {| x | Break( x ) } )
   BEGIN SEQUENCE
      USE ( DB_SRT ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS srt
      lSortOpenOk := .T.
   RECOVER USING oError
      OutStd( "SORT REOPEN raised: " + oError:description + hb_eol() )
   END SEQUENCE
   ErrorBlock( oOldEB )

   IF lSortOpenOk
      lSortDataOk := srt->( RecCount() ) == 5 .AND. ;
                     srt->( dbGoTo( 1 ), AllTrim( srt->NM ) ) == "Cinc"   .AND. ;
                     srt->( dbGoTo( 2 ), AllTrim( srt->NM ) ) == "Dos"    .AND. ;
                     srt->( dbGoTo( 3 ), AllTrim( srt->NM ) ) == "Quatre" .AND. ;
                     srt->( dbGoTo( 4 ), AllTrim( srt->NM ) ) == "Tres"   .AND. ;
                     srt->( dbGoTo( 5 ), AllTrim( srt->NM ) ) == "Uno"    .AND. ;
                     srt->( dbGoTo( 1 ), srt->ID ) == 5 .AND. ;
                     srt->( dbGoTo( 5 ), srt->ID ) == 1
      srt->( dbCloseArea() )
   ENDIF

   check( "Sorted destination content matches expected order by NM", ;
          lSortOpenOk .AND. lSortDataOk )

   cleanup()

   OutStd( hb_eol() + ;
           "Tests: " + hb_NToS( s_nTotal ) + " total | " + ;
           hb_NToS( s_nPass ) + " passed | " + ;
           hb_NToS( s_nFail ) + " failed" + hb_eol() )
   OutStd( "End test..." + hb_eol() )

RETURN
