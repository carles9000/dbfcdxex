/*-----------------------------------------------------------
  File ......: sample13.prg
  Author.....: Charly 9000
  Created....: 2026-12-07
  Modified...: 2026-12-07
  Version....: 1.0.0
  Description: Baseline benchmark - DBFCDX (plain) vs DBFCDXEX (p8b)
               Measures: open, sequential read, 20k seeks, 50k updates.
  Usage      : go_msvc64 sample13
  Notes      : Writes bench-baseline.md fragment to stdout. Re-run after
               every optimization phase to compare.
 -----------------------------------------------------------*/

REQUEST DBFCDXEX, DBFCDX, DBFFPT
REQUEST FIELDGET, FIELDPUT

#define N_RECS      100000
#define N_SEEKS      20000
#define N_UPDATES    50000
#define DB_PASS     "BenchPass123"

STATIC FUNCTION aStruct()
   RETURN { { "ID",      "N",  8, 0 }, ;
            { "NOMBRE",  "C", 30, 0 }, ;
            { "IMPORTE", "N",  9, 2 }, ;
            { "FECHA",   "D",  8, 0 } }

STATIC PROCEDURE RemoveFiles( cBase )
   LOCAL aExt := { ".dbf", ".cdx", ".fpt" }
   LOCAL i
   FOR i := 1 TO LEN( aExt )
      IF FILE( cBase + aExt[ i ] )
         FERASE( cBase + aExt[ i ] )
      ENDIF
   NEXT
   RETURN

STATIC PROCEDURE Populate( cFile, cRdd, cPass )
   LOCAL i
   dbCreate( cFile, aStruct(), "DBFCDX" )
   USE ( cFile ) VIA "DBFCDX" EXCLUSIVE NEW
   FOR i := 1 TO N_RECS
      dbAppend()
      FIELDPUT( 1, i )
      FIELDPUT( 2, "Name_" + STRZERO( i, 8 ) )
      FIELDPUT( 3, i * 1.25 )
      FIELDPUT( 4, DATE() )
   NEXT
   USE
   IF cRdd == "DBFCDXEX" .AND. ! EMPTY( cPass )
      DbfcdxexSetup( cPass )
      USE ( cFile ) VIA "DBFCDXEX" EXCLUSIVE NEW
      IF ! CDXEX_EncryptTable()
         ? "ERROR: CDXEX_EncryptTable failed for " + cFile
      ENDIF
      USE
   ENDIF
   IF ! EMPTY( cPass )
      DbfcdxexSetup( cPass )
   ENDIF
   USE ( cFile ) VIA ( cRdd ) EXCLUSIVE NEW
   INDEX ON FIELD->ID TAG TG_ID
   USE
   RETURN

STATIC FUNCTION BenchOpen( cFile, cRdd, cPass )
   LOCAL nT0, nT1
   LOCAL n
   nT0 := hb_milliSeconds()
   FOR n := 1 TO 10
      IF ! EMPTY( cPass )
         DbfcdxexSetup( cPass )
      ENDIF
      USE ( cFile ) VIA ( cRdd ) SHARED NEW
      USE
   NEXT
   nT1 := hb_milliSeconds()
   RETURN ( nT1 - nT0 ) / 10

STATIC FUNCTION BenchRead( cFile, cRdd, cPass )
   LOCAL nT0, nT1
   LOCAL xDummy
   IF ! EMPTY( cPass )
      DbfcdxexSetup( cPass )
   ENDIF
   USE ( cFile ) VIA ( cRdd ) SHARED NEW
   dbGoTop()
   nT0 := hb_milliSeconds()
   DO WHILE ! EOF()
      xDummy := FIELDGET( 1 )
      xDummy := FIELDGET( 2 )
      xDummy := FIELDGET( 3 )
      xDummy := FIELDGET( 4 )
      dbSkip()
   ENDDO
   nT1 := hb_milliSeconds()
   USE
   HB_SYMBOL_UNUSED( xDummy )
   RETURN nT1 - nT0

STATIC FUNCTION BenchSeek( cFile, cRdd, cPass )
   LOCAL nT0, nT1
   LOCAL i, nHit := 0
   IF ! EMPTY( cPass )
      DbfcdxexSetup( cPass )
   ENDIF
   USE ( cFile ) VIA ( cRdd ) SHARED NEW
   ORDSETFOCUS( "TG_ID" )
   nT0 := hb_milliSeconds()
   FOR i := 1 TO N_SEEKS
      IF dbSeek( ( ( i * 4999 ) % N_RECS ) + 1 )
         nHit++
      ENDIF
   NEXT
   nT1 := hb_milliSeconds()
   USE
   HB_SYMBOL_UNUSED( nHit )
   RETURN nT1 - nT0

STATIC FUNCTION BenchUpdate( cFile, cRdd, cPass )
   LOCAL nT0, nT1
   LOCAL i
   IF ! EMPTY( cPass )
      DbfcdxexSetup( cPass )
   ENDIF
   USE ( cFile ) VIA ( cRdd ) EXCLUSIVE NEW
   nT0 := hb_milliSeconds()
   FOR i := 1 TO N_UPDATES
      dbGoTo( ( ( i * 7919 ) % N_RECS ) + 1 )
      FIELDPUT( 3, FIELDGET( 3 ) + 0.01 )
   NEXT
   nT1 := hb_milliSeconds()
   USE
   RETURN nT1 - nT0

PROCEDURE Main()
   LOCAL cDir     := "." + hb_ps() + "bench_tmp"
   LOCAL cPlain   := cDir + hb_ps() + "bench_plain.dbf"
   LOCAL cCrypt   := cDir + hb_ps() + "bench_crypt.dbf"
   LOCAL nOpenP, nOpenC, nReadP, nReadC, nSeekP, nSeekC, nUpdP, nUpdC


   IF ! hb_DirExists( cDir )
      hb_DirCreate( cDir )
   ENDIF
   RemoveFiles( cDir + hb_ps() + "bench_plain" )
   RemoveFiles( cDir + hb_ps() + "bench_crypt" )

   ? "=== DBFCDXEX baseline bench (p8b) ==="
   ? "Records   :", N_RECS
   ? "Seeks     :", N_SEEKS
   ? "Updates   :", N_UPDATES
   ?

   ? "Populating plain  ... "
   Populate( cPlain, "DBFCDX",   "" )
   ? "Populating crypt  ... "
   Populate( cCrypt, "DBFCDXEX", DB_PASS )

   ? "Bench OPEN (avg of 10)..."
   nOpenP := BenchOpen( cPlain, "DBFCDX",   "" )
   nOpenC := BenchOpen( cCrypt, "DBFCDXEX", DB_PASS )

   ? "Bench READ (sequential full scan)..."
   nReadP := BenchRead( cPlain, "DBFCDX",   "" )
   nReadC := BenchRead( cCrypt, "DBFCDXEX", DB_PASS )

   ? "Bench SEEK (" + hb_NToS( N_SEEKS ) + " random seeks)..."
   nSeekP := BenchSeek( cPlain, "DBFCDX",   "" )
   nSeekC := BenchSeek( cCrypt, "DBFCDXEX", DB_PASS )

   ? "Bench UPDATE (" + hb_NToS( N_UPDATES ) + " random updates)..."
   nUpdP := BenchUpdate( cPlain, "DBFCDX",   "" )
   nUpdC := BenchUpdate( cCrypt, "DBFCDXEX", DB_PASS )

   ?
   ? "| operation | DBFCDX (ms) | DBFCDXEX (ms) | overhead |"
   ? "|-----------|-------------|---------------|----------|"
   ? "| open      | " + PadL( STR( nOpenP, 10, 2 ), 11 ) + " | " + PadL( STR( nOpenC, 10, 2 ), 13 ) + " | " + PadL( STR( ( nOpenC - nOpenP ) * 100 / Max( nOpenP, 0.01 ), 7, 1 ) + "%", 8 ) + " |"
   ? "| read      | " + PadL( STR( nReadP, 10 ),     11 ) + " | " + PadL( STR( nReadC, 10 ),     13 ) + " | " + PadL( STR( ( nReadC - nReadP ) * 100 / Max( nReadP, 1 ), 7, 1 ) + "%", 8 ) + " |"
   ? "| seeks     | " + PadL( STR( nSeekP, 10 ),     11 ) + " | " + PadL( STR( nSeekC, 10 ),     13 ) + " | " + PadL( STR( ( nSeekC - nSeekP ) * 100 / Max( nSeekP, 1 ), 7, 1 ) + "%", 8 ) + " |"
   ? "| updates   | " + PadL( STR( nUpdP,  10 ),     11 ) + " | " + PadL( STR( nUpdC,  10 ),     13 ) + " | " + PadL( STR( ( nUpdC  - nUpdP )  * 100 / Max( nUpdP,  1 ), 7, 1 ) + "%", 8 ) + " |"
   ?

   RETURN
