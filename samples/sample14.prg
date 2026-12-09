/*-----------------------------------------------------------
  File ......: sample14.prg
  Author.....: Charly 9000
  Created....: 2026-12-08
  Modified...: 2026-12-08
  Version....: 1.0.0
  Description: End-to-end benchmark for DBFCDXEX v1.0.  Measures every
               public operation over a mixed-type table with N records
               (default 100 000), reporting ms + MB/s where relevant.
  Usage      : go_msvc64 sample14  (builds + runs with default N=100000)
               sample14.exe [N]  to run with custom record count
  Notes      : Table lives in ./data/bench_all.dbf (+ .fpt + .cdx).
               Every section cleans up after itself; final table is
               left on disk for manual inspection unless argument
               "clean" is passed.
 -----------------------------------------------------------*/

#include "fileio.ch"

REQUEST DBFCDXEX, DBFCDX, DBFFPT
REQUEST FIELDGET, FIELDPUT

#define DEF_RECS    100000
#define DB_PASS     "BenchKey_V1"
#define DB_DIR      "data"
#define DB_PLAIN    "bench_plain"
#define DB_ENC      "bench_enc"
#define DB_NAME     "bench_plain"   /* legacy alias (kept to avoid code churn) */

STATIC s_nRecs := DEF_RECS

STATIC FUNCTION cFile( cBase, cExt )
   RETURN DB_DIR + "/" + cBase + cExt

STATIC FUNCTION aStruct()
   RETURN { ;
      { "ID",      "N",  8, 0 }, ;
      { "NAME",    "C", 30, 0 }, ;
      { "AMOUNT",  "N", 12, 2 }, ;
      { "RATIO",   "F", 10, 4 }, ;
      { "FDATE",   "D",  8, 0 }, ;
      { "ACTIVE",  "L",  1, 0 }, ;
      { "NOTES",   "M", 10, 0 } }

STATIC PROCEDURE cleanup( cBase )
   LOCAL c
   FOR EACH c IN { ".dbf", ".fpt", ".cdx" }
      IF hb_FileExists( cFile( cBase, c ) )
         FERASE( cFile( cBase, c ) )
      ENDIF
   NEXT
RETURN

STATIC FUNCTION fileSize( cPath )
   LOCAL n := 0, hFH := hb_vfOpen( cPath, FO_READ )
   IF hFH != NIL
      n := hb_vfSize( hFH )
      hb_vfClose( hFH )
   ENDIF
RETURN n

STATIC FUNCTION fmtMs( nMs )
   /* 16-char right-aligned string ending in a non-space char ('s') so
    * " | " separators stay aligned between " ms" and " s" values */
   LOCAL cOut
   IF nMs < 1000
      cOut := padL( Transform( nMs, "9,999.99" ), 10 ) + " ms"   /* 13 chars */
   ELSE
      cOut := padL( Transform( nMs / 1000, "9,999.999" ), 10 ) + " s"   /* 13 chars */
   ENDIF
   RETURN padL( cOut, 16 )

STATIC FUNCTION fmtNA()
   /* 16-char right-aligned "-" placeholder, same width as fmtMs */
   RETURN padL( "-", 16 )

STATIC FUNCTION fmtMBs( nBytes, nMs )
   LOCAL nMB
   IF nMs <= 0 .OR. nBytes <= 0
      RETURN "       -       "
   ENDIF
   nMB := ( nBytes / 1048576 ) / ( nMs / 1000 )
   RETURN padL( Transform( nMB, "99,999.99" ), 10 ) + " MB/s"

STATIC PROCEDURE head( cTag )
   OutStd( hb_eol() + "--- " + cTag + " " + ;
           Replicate( "-", Max( 0, 56 - Len( cTag ) ) ) + hb_eol() )
RETURN

STATIC PROCEDURE report( cName, nMs, nBytes )
   OutStd( "  " + padR( cName, 38 ) + fmtMs( nMs ) )
   IF nBytes > 0
      OutStd( "   " + fmtMBs( nBytes, nMs ) )
   ENDIF
   OutStd( hb_eol() )
RETURN

/* -------- bench routines (cBase = base table name, no extension) -------- */

STATIC FUNCTION bPopulate( cBase )
   LOCAL i, nT0, nT1
   LOCAL cLongText := Replicate( "Lorem ipsum dolor sit amet. ", 5 )

   cleanup( cBase )
   dbCreate( cFile( cBase, "" ), aStruct(), "DBFCDX" )
   USE ( cFile( cBase, "" ) ) VIA "DBFCDX" EXCLUSIVE NEW
   OutStd( "Building table (" + hb_NToS( s_nRecs ) + " reg): " )
   nT0 := hb_milliSeconds()
   FOR i := 1 TO s_nRecs
      dbAppend()
      FIELDPUT( 1, i )
      FIELDPUT( 2, "Name_" + StrZero( i, 8 ) )
      FIELDPUT( 3, i * 1.25 )
      FIELDPUT( 4, i / 7.0 )
      FIELDPUT( 5, Date() )
      FIELDPUT( 6, ( i % 2 == 0 ) )
      FIELDPUT( 7, cLongText + " #" + hb_NToS( i ) )
      IF i % 2000 == 0
         OutStd( "." )
      ENDIF
   NEXT
   dbCommit()
   nT1 := hb_milliSeconds()
   USE
   OutStd( hb_eol() )
RETURN nT1 - nT0

STATIC FUNCTION bCopy( cSrc, cDst )
   LOCAL nT0, nT1
   cleanup( cDst )
   USE ( cFile( cSrc, "" ) ) VIA "DBFCDX" EXCLUSIVE NEW
   nT0 := hb_milliSeconds()
   __dbCopy( cFile( cDst, "" ), , , , , , , "DBFCDX" )
   nT1 := hb_milliSeconds()
   USE
RETURN nT1 - nT0

STATIC FUNCTION bEncrypt( cBase, cPass )
   LOCAL nT0, nT1
   DbfcdxexSetup( cPass )
   USE ( cFile( cBase, "" ) ) VIA "DBFCDXEX" EXCLUSIVE NEW
   nT0 := hb_milliSeconds()
   CDXEX_EncryptTable()
   nT1 := hb_milliSeconds()
   USE
RETURN nT1 - nT0

STATIC FUNCTION bDecrypt( cBase, cPass )
   LOCAL nT0, nT1
   DbfcdxexSetup( cPass )
   USE ( cFile( cBase, "" ) ) VIA "DBFCDXEX" EXCLUSIVE NEW
   nT0 := hb_milliSeconds()
   CDXEX_DecryptTable()
   nT1 := hb_milliSeconds()
   USE
RETURN nT1 - nT0

STATIC FUNCTION bReadAll( cBase, cRdd, cPass )
   LOCAL nT0, nT1, nSum := 0
   IF ! Empty( cPass )
      DbfcdxexSetup( cPass )
   ENDIF
   USE ( cFile( cBase, "" ) ) VIA ( cRdd ) SHARED NEW
   nT0 := hb_milliSeconds()
   dbGoTop()
   DO WHILE ! EOF()
      nSum += FIELDGET( 1 )
      dbSkip()
   ENDDO
   nT1 := hb_milliSeconds()
   USE
RETURN nT1 - nT0

STATIC FUNCTION bRandGoto( cBase, cRdd, cPass, nHits )
   LOCAL nT0, nT1, i, nR, nSum := 0
   IF ! Empty( cPass )
      DbfcdxexSetup( cPass )
   ENDIF
   USE ( cFile( cBase, "" ) ) VIA ( cRdd ) SHARED NEW
   nT0 := hb_milliSeconds()
   FOR i := 1 TO nHits
      nR := Int( hb_Random() * s_nRecs ) + 1
      dbGoTo( nR )
      nSum += FIELDGET( 1 )
   NEXT
   nT1 := hb_milliSeconds()
   USE
RETURN nT1 - nT0

STATIC FUNCTION bUpdateOne( cBase, cRdd, cPass )
   LOCAL nT0, nT1
   IF ! Empty( cPass )
      DbfcdxexSetup( cPass )
   ENDIF
   USE ( cFile( cBase, "" ) ) VIA ( cRdd ) EXCLUSIVE NEW
   dbGoTo( Int( s_nRecs / 2 ) )
   nT0 := hb_milliSeconds()
   FIELDPUT( 3, 999999.99 )
   dbCommit()
   nT1 := hb_milliSeconds()
   USE
RETURN nT1 - nT0

STATIC FUNCTION bUpdateAll( cBase, cRdd, cPass )
   LOCAL nT0, nT1
   IF ! Empty( cPass )
      DbfcdxexSetup( cPass )
   ENDIF
   USE ( cFile( cBase, "" ) ) VIA ( cRdd ) EXCLUSIVE NEW
   nT0 := hb_milliSeconds()
   dbGoTop()
   DO WHILE ! EOF()
      FIELDPUT( 3, FIELDGET( 3 ) + 0.01 )
      dbSkip()
   ENDDO
   dbCommit()
   nT1 := hb_milliSeconds()
   USE
RETURN nT1 - nT0

STATIC FUNCTION bIndex( cBase, cRdd, cPass )
   LOCAL nT0, nT1
   IF ! Empty( cPass )
      DbfcdxexSetup( cPass )
   ENDIF
   USE ( cFile( cBase, "" ) ) VIA ( cRdd ) EXCLUSIVE NEW
   nT0 := hb_milliSeconds()
   INDEX ON FIELD->ID    TAG TG_ID
   INDEX ON FIELD->NAME  TAG TG_NAME
   INDEX ON FIELD->FDATE TAG TG_DATE
   nT1 := hb_milliSeconds()
   USE
RETURN nT1 - nT0

STATIC FUNCTION bSeek( cBase, cRdd, cPass, nHits )
   LOCAL nT0, nT1, i, nR
   IF ! Empty( cPass )
      DbfcdxexSetup( cPass )
   ENDIF
   USE ( cFile( cBase, "" ) ) VIA ( cRdd ) SHARED NEW
   OrdSetFocus( "TG_ID" )
   nT0 := hb_milliSeconds()
   FOR i := 1 TO nHits
      nR := Int( hb_Random() * s_nRecs ) + 1
      dbSeek( nR )
   NEXT
   nT1 := hb_milliSeconds()
   USE
RETURN nT1 - nT0

STATIC FUNCTION bIsOurSign( cBase )
   LOCAL nT0, nT1, i
   nT0 := hb_milliSeconds()
   FOR i := 1 TO 100
      CDXEX_IsOurSign( cFile( cBase, "" ) )
   NEXT
   nT1 := hb_milliSeconds()
RETURN ( nT1 - nT0 ) / 100

STATIC FUNCTION bCheckL1( cBase )
   LOCAL nT0, nT1
   nT0 := hb_milliSeconds()
   CDXEX_Check( cFile( cBase, "" ), 1 )
   nT1 := hb_milliSeconds()
RETURN nT1 - nT0

STATIC FUNCTION bCheckL2( cBase, cPass )
   LOCAL nT0, nT1
   nT0 := hb_milliSeconds()
   CDXEX_Check( cFile( cBase, "" ), 2, cPass )
   nT1 := hb_milliSeconds()
RETURN nT1 - nT0

/* -------- main -------- */

PROCEDURE Main( cArg1 )
   LOCAL nRecs := DEF_RECS
   LOCAL nBuild, nCopyMs, nEncMs, nDecMs
   LOCAL nSumP := 0, nSumE := 0
   LOCAL getlist := {}

   IF ! hb_DirExists( DB_DIR )
      hb_DirCreate( DB_DIR )
   ENDIF

   IF HB_ISSTRING( cArg1 ) .AND. Val( cArg1 ) >= 1
      nRecs := Int( Val( cArg1 ) )
   ENDIF

   CLS
   @ Row(), Col() SAY "Reg.: " GET nRecs PICTURE "9,999,999"
   READ
   IF nRecs < 1
      nRecs := DEF_RECS
   ENDIF
   s_nRecs := nRecs

   OutStd( hb_eol() + "=== DBFCDXEX v1.0 bench ===  (N = " + ;
           hb_NToS( s_nRecs ) + " records)" + hb_eol() + hb_eol() )

   /* ---- setup phase: build / copy / encrypt --------------------- */
   nBuild  := bPopulate( DB_PLAIN )
   OutStd( "  Plain table ready               " + fmtMs( nBuild )  + hb_eol() )

   nCopyMs := bCopy( DB_PLAIN, DB_ENC )
   OutStd( "  COPY TO " + padR( DB_ENC, 24 )  + fmtMs( nCopyMs ) + hb_eol() )

   nEncMs  := bEncrypt( DB_ENC, DB_PASS )
   OutStd( "  Encrypt " + padR( DB_ENC, 24 )  + fmtMs( nEncMs )  + hb_eol() )

   /* ---- comparison phase: Plain | Crypted -----------------------
    * Column widths:  name(38) + value(16) + " | " + value(16)      */
   OutStd( hb_eol() )
   OutStd( "  " + padR( "Operation", 38 ) + ;
           padL( "Plain", 16 ) + " | " + padL( "Crypted", 16 ) + hb_eol() )
   OutStd( "  " + Replicate( "-", 55 ) + "+" + Replicate( "-", 17 ) + hb_eol() )

   nSumP += pair( "Sequential read-all", ;
      bReadAll(   DB_PLAIN, "DBFCDX", "" ), ;
      bReadAll(   DB_ENC,   "DBFCDXEX", DB_PASS ), @nSumE )

   nSumP += pair( "Random GOTO x 10 000", ;
      bRandGoto(  DB_PLAIN, "DBFCDX", "", 10000 ), ;
      bRandGoto(  DB_ENC,   "DBFCDXEX", DB_PASS, 10000 ), @nSumE )

   nSumP += pair( "Update 1 field / 1 rec", ;
      bUpdateOne( DB_PLAIN, "DBFCDX", "" ), ;
      bUpdateOne( DB_ENC,   "DBFCDXEX", DB_PASS ), @nSumE )

   nSumP += pair( "Update 1 field / all recs", ;
      bUpdateAll( DB_PLAIN, "DBFCDX", "" ), ;
      bUpdateAll( DB_ENC,   "DBFCDXEX", DB_PASS ), @nSumE )

   nSumP += pair( "INDEX x 3 tags (ID/NAME/FDATE)", ;
      bIndex(     DB_PLAIN, "DBFCDX", "" ), ;
      bIndex(     DB_ENC,   "DBFCDXEX", DB_PASS ), @nSumE )

   nSumP += pair( "SEEK x 10 000", ;
      bSeek(      DB_PLAIN, "DBFCDX", "", 10000 ), ;
      bSeek(      DB_ENC,   "DBFCDXEX", DB_PASS, 10000 ), @nSumE )

   nSumP += pair( "CDXEX_IsOurSign (avg of 100)", ;
      bIsOurSign( DB_PLAIN ), ;
      bIsOurSign( DB_ENC   ), @nSumE )

   nSumP += pair( "CDXEX_Check level 1", ;
      bCheckL1(   DB_PLAIN ), ;
      bCheckL1(   DB_ENC   ), @nSumE )

   nSumP += pair( "CDXEX_Check level 2 (full pw)", ;
      -1, ;                                         /* n/a for plain */
      bCheckL2(   DB_ENC, DB_PASS ), @nSumE )

   nDecMs := bDecrypt( DB_ENC, DB_PASS )
   nSumP += pair( "CDXEX_DecryptTable (enc->plain)", ;
      -1, nDecMs, @nSumE )

   OutStd( "  " + Replicate( "-", 55 ) + "+" + Replicate( "-", 17 ) + hb_eol() )
   OutStd( "  " + padR( "TOTAL", 38 ) + ;
           fmtMs( nSumP ) + " | " + fmtMs( nSumE ) + hb_eol() )

   /* ---- cleanup + wait ------------------------------------------ */
   cleanup( DB_PLAIN )
   cleanup( DB_ENC )
   OutStd( hb_eol() + "Press any key to exit..." + hb_eol() )
   Inkey( 0 )

RETURN

/* print "  name  plain | crypted", -1 means n/a.  Returns the plain value
 * (or 0 when n/a) so caller can sum it; nSumE is incremented by reference. */
STATIC FUNCTION pair( cName, nMsP, nMsE, nSumE )
   LOCAL cP := iif( nMsP < 0, fmtNA(), fmtMs( nMsP ) )
   LOCAL cE := iif( nMsE < 0, fmtNA(), fmtMs( nMsE ) )
   OutStd( "  " + padR( cName, 38 ) + cP + " | " + cE + hb_eol() )
   IF nMsE >= 0
      nSumE += nMsE
   ENDIF
RETURN iif( nMsP < 0, 0, nMsP )
