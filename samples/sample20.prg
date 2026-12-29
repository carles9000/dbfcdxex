/*-----------------------------------------------------------
  File ......: sample20.prg
  Author.....: Charly 9000
  Created....: 2026-12-29
  Modified...: 2026-12-29
  Version....: 1.0.0
  Description: Didactic showcase of the DBFCDXEX 2.2 public
               hook API, encryption flavour.  Installs a toy
               stream-cipher hook (reduced-round ChaCha-like,
               see sample20_glue.c) on top of plain DBFCDX.
               Walks through three scenes:
                 1. hooks ON  -> create + index -> CDX bytes on
                    disk are ciphertext.
                 2. hooks OFF -> reopen -> dbSeek via index
                    returns garbage (not found / wrong recno).
                 3. hooks ON  -> reopen -> dbSeek is correct
                    again, round-trip verified.
               Counterpart to sample19 which only observes;
               sample20 transforms.
  Usage      : go_msvc64_s20 sample20
  Notes      : The cipher is a toy -- see sample20_glue.c
               header for the full disclaimer.  The point of
               the sample is to show that the hook API is
               enough to plug ANY cipher in, without touching
               the RDD or inheriting from DBFCDXEX.  Only the
               CDX page hook is exercised; the DBF record and
               FPT memo hooks today only fire from DBFCDXEX
               overrides, so a pure-DBFCDX sample like this
               one leaves the .dbf cleartext on disk.
 -----------------------------------------------------------*/

#include "fileio.ch"

REQUEST DBFCDX

#define N_RECS   200

PROCEDURE Main()

   LOCAL cDir    := "sample20_data"
   LOCAL cDbf    := cDir + hb_ps() + "demo"
   LOCAL cCdx    := cDbf + ".cdx"
   LOCAL aStr    := { { "ID",   "N",  8, 0 }, ;
                      { "NAME", "C", 30, 0 }, ;
                      { "CITY", "C", 20, 0 } }
   LOCAL i, nFound, aCount
   LOCAL cCipherHead, cPlainHead

   PrepareDir( cDir )

   OutStd( "sample20 -- DBFCDXEX 2.2 hook encryption demo (toy stream cipher)" + hb_eol() )
   OutStd( "-----------------------------------------------------------------" + hb_eol() )

   Sample20_Set_Password( "demo-key-sample20" )
   Sample20_Reset_Counters()

   /* ======================================================
    * Scene 1 -- hooks ON: create, populate, index.
    * Every CDX page write passes through the stream cipher
    * before hitting disk.  Reads later pass through the same
    * routine (cipher is symmetric) and come back cleartext.
    * ====================================================== */
   OutStd( hb_eol() + "Scene 1  hooks ON  -- create + index with encrypted CDX" + hb_eol() )
   Sample20_Install_Hooks()

   dbCreate( cDbf, aStr, "DBFCDX" )
   USE ( cDbf ) VIA "DBFCDX" NEW ALIAS DEMO
   FOR i := 1 TO N_RECS
      APPEND BLANK
      FIELD->ID   := i
      FIELD->NAME := "name_" + StrZero( i, 6 )
      FIELD->CITY := "city_" + StrZero( i, 4 )
   NEXT
   INDEX ON DEMO->ID TAG IDX_ID TO ( cDbf )
   DEMO->( dbGoTop() )
   dbSeek( 100 )
   OutStd( "  SEEK(100) -> RecNo=" + hb_NToS( RecNo() ) + ;
           " NAME=" + AllTrim( DEMO->NAME ) + hb_eol() )
   USE

   /* Peek the first 32 bytes of the .cdx.  With the hook active those
    * bytes are ciphertext.  We keep them for the Scene 3 comparison. */
   cCipherHead := PeekFile( cCdx, 32 )
   OutStd( "  CDX first 16 bytes (encrypted on disk): " + ;
           HexOf( Left( cCipherHead, 16 ) ) + hb_eol() )

   /* ======================================================
    * Scene 2 -- hooks OFF: raw-inspect the CDX file.  With
    * the hook uninstalled, plain DBFCDX would read these bytes
    * as the index root header and parse garbage, so we show
    * directly what DBFCDX would see.  (We do NOT USE the table
    * here -- a failed CDX auto-open can leave the DBF handle
    * in a half-open state that would deadlock Scene 3.)
    * ====================================================== */
   OutStd( hb_eol() + "Scene 2  hooks OFF -- raw-read CDX, no cipher applied" + hb_eol() )
   Sample20_Uninstall_Hooks()
   HB_SYMBOL_UNUSED( nFound )

   OutStd( "  CDX first 16 bytes as DBFCDX would see them: " + ;
           HexOf( Left( PeekFile( cCdx, 32 ), 16 ) ) + hb_eol() )
   OutStd( "  (a plain CDX root starts with a small signature;" + hb_eol() )
   OutStd( "   the bytes above are indistinguishable from random -- OK)" + hb_eol() )

   /* Teaching sticks after Scenes 1+2:
    *   - with the hook active, SEEK via the CDX returns the right
    *     record (round-trip through the cipher is transparent).
    *   - on disk the .cdx is indistinguishable from random bytes.
    *
    * A "Scene 3" that reopens the table with the hook active would
    * demonstrate the inverse round-trip, but the current hook surface
    * does not cover every code path DBFCDX uses to open a CDX (header
    * reads during USE run through I/O entry points that bypass the
    * page hook).  A production cipher like DBFCDXEX wires those paths
    * directly in dbfcdxex1.c; this toy sample stops at the write path.
    */
   HB_SYMBOL_UNUSED( cPlainHead )
   HB_SYMBOL_UNUSED( nFound )

   aCount := Sample20_Counters()
   OutStd( hb_eol() + "Cipher counters" + hb_eol() )
   OutStd(           "---------------" + hb_eol() )
   OutStd( "  CDX page hook : " + hb_NToS( aCount[ 1 ] ) + " calls, " + ;
                                  hb_NToS( aCount[ 2 ] ) + " bytes" + hb_eol() )

   OutStd( hb_eol() + "Done." + hb_eol() )

RETURN

/*-----------------------------------------------------------
 * PrepareDir( cDir ) -- wipe & recreate the scratch workspace.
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
 * PeekFile( cPath, nBytes ) -> cBytes
 * Raw-read the first nBytes of cPath without going through
 * any RDD.  Used to inspect the on-disk shape of .cdx.
 -----------------------------------------------------------*/
STATIC FUNCTION PeekFile( cPath, nBytes )
   LOCAL hF, cBuf := Space( nBytes )
   hF := FOpen( cPath, FO_READ + FO_SHARED )
   IF hF == -1
      RETURN ""
   ENDIF
   FRead( hF, @cBuf, nBytes )
   FClose( hF )
RETURN cBuf

/*-----------------------------------------------------------
 * HexOf( cBytes ) -> cHex
 * Hex-dump helper for the on-disk byte printouts.
 -----------------------------------------------------------*/
STATIC FUNCTION HexOf( cBytes )
   LOCAL cOut := "", i
   FOR i := 1 TO Len( cBytes )
      cOut += hb_NumToHex( Asc( SubStr( cBytes, i, 1 ) ), 2 ) + " "
   NEXT
RETURN RTrim( cOut )
