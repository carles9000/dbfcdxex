/*-----------------------------------------------------------
  File ......: sample10.prg
  Author.....: Charly 9000
  Created....: 2026-12-08
  Modified...: 2026-12-09
  Version....: 1.0.0
  Description: Smoke test for CDXEX_Check().  Covers level 1
               (structural) and level 2 (crypto probe) over
               plain, encrypted, truncated, and wrong-password
               scenarios.
  Usage      : go_msvc64 sample10
 -----------------------------------------------------------*/

#include "fileio.ch"

REQUEST DBFCDXEX, DBFCDX

#define F_PLAIN   "t_chk_plain.dbf"
#define F_ENC     "t_chk_enc.dbf"
#define F_TRUNC   "t_chk_trunc.dbf"
#define F_EMPTY   "t_chk_empty.dbf"
#define PASS_OK   "SecretKey123"
#define PASS_BAD  "WrongKey_X9"

STATIC s_nT := 0, s_nP := 0, s_nF := 0

STATIC PROCEDURE ok( cName, lExp )
   s_nT++
   IF lExp
      s_nP++
      OutStd( "PASS " + cName + hb_eol() )
   ELSE
      s_nF++
      OutStd( "FAIL " + cName + hb_eol() )
   ENDIF
RETURN

STATIC FUNCTION aStruct()
   RETURN { { "ID", "N", 4, 0 }, { "NM", "C", 10, 0 }, { "DT", "D", 8, 0 } }

STATIC PROCEDURE cleanup()
   LOCAL c, f
   FOR EACH f IN { F_PLAIN, F_ENC, F_TRUNC, F_EMPTY }
      FOR EACH c IN { ".dbf", ".fpt", ".cdx" }
         IF hb_FileExists( hb_FNameExtSet( f, c ) )
            FERASE( hb_FNameExtSet( f, c ) )
         ENDIF
      NEXT
   NEXT
RETURN

STATIC PROCEDURE dumpResult( cTag, hR )
   LOCAL c
   OutStd( "  [" + cTag + "] success=" + iif( hR[ "success" ], "T", "F" ) + ;
           " level=" + hb_NToS( hR[ "level" ] ) + ;
           " recs="  + hb_NToS( hR[ "records" ] ) + ;
           " err="   + hb_NToS( hR[ "errors" ] ) + hb_eol() )
   FOR EACH c IN hR[ "msgs" ]
      OutStd( "       - " + c + hb_eol() )
   NEXT
RETURN

PROCEDURE Main()
   LOCAL hR, hFH

   OutStd( "=== CDXEX_Check smoke test ===" + hb_eol() )
   cleanup()

   /* ---- plain table ---- */
   dbCreate( F_PLAIN, aStruct(), "DBFCDX" )
   USE ( F_PLAIN ) VIA "DBFCDX" EXCLUSIVE NEW
   dbAppend() ; FIELDPUT( 1, 1 ) ; FIELDPUT( 2, "Ana" ) ; FIELDPUT( 3, hb_SToD( "20261201" ) )
   dbAppend() ; FIELDPUT( 1, 2 ) ; FIELDPUT( 2, "Bru" ) ; FIELDPUT( 3, hb_SToD( "20261202" ) )
   USE

   hR := CDXEX_Check( F_PLAIN, 1 )
   dumpResult( "plain L1", hR )
   ok( "plain L1 ok",      hR[ "success" ] )
   ok( "plain L1 nRecs=2", hR[ "records" ] == 2 )

   hR := CDXEX_Check( F_PLAIN, 2 )     /* no password; table not encrypted */
   dumpResult( "plain L2", hR )
   ok( "plain L2 ok (not encrypted → nothing to probe)", hR[ "success" ] )

   /* ---- encrypted table ---- */
   DbfcdxexSetup( PASS_OK )
   dbCreate( F_ENC, aStruct(), "DBFCDXEX" )
   USE ( F_ENC ) VIA "DBFCDXEX" EXCLUSIVE NEW
   dbAppend() ; FIELDPUT( 1, 1 ) ; FIELDPUT( 2, "Clau" ) ; FIELDPUT( 3, hb_SToD( "20261201" ) )
   dbAppend() ; FIELDPUT( 1, 2 ) ; FIELDPUT( 2, "Marc" ) ; FIELDPUT( 3, hb_SToD( "20261202" ) )
   USE

   hR := CDXEX_Check( F_ENC, 1 )
   dumpResult( "enc L1", hR )
   ok( "enc L1 structural ok", hR[ "success" ] )

   hR := CDXEX_Check( F_ENC, 2, PASS_OK )
   dumpResult( "enc L2 ok", hR )
   ok( "enc L2 with correct pass → lOk", hR[ "success" ] )

   hR := CDXEX_Check( F_ENC, 2, PASS_BAD )
   dumpResult( "enc L2 bad", hR )
   ok( "enc L2 with WRONG pass → !lOk",  ! hR[ "success" ] )
   ok( "enc L2 bad pass → 'Invalid password' msg", ;
       Len( hR[ "msgs" ] ) > 0 .AND. hR[ "msgs" ][ 1 ] == "Invalid password" )

   hR := CDXEX_Check( F_ENC, 2 )       /* password omitted */
   dumpResult( "enc L2 nopw", hR )
   ok( "enc L2 without pass → !lOk",     ! hR[ "success" ] )

   /* ---- empty encrypted table: level 2 cannot verify password ---- */
   DbfcdxexSetup( PASS_OK )
   dbCreate( F_EMPTY, aStruct(), "DBFCDXEX" )

   hR := CDXEX_Check( F_EMPTY, 2, PASS_OK )
   dumpResult( "empty L2 ok", hR )
   ok( "empty table L2 → lOk (no records to probe)", hR[ "success" ] )
   ok( "empty table L2 → nRecords=0",                hR[ "records" ] == 0 )
   ok( "empty table L2 → 'password not verifiable' msg", ;
       Len( hR[ "msgs" ] ) > 0 .AND. ;
       "not verifiable" $ hR[ "msgs" ][ 1 ] )

   hR := CDXEX_Check( F_EMPTY, 2, PASS_BAD )
   dumpResult( "empty L2 bad", hR )
   ok( "empty table L2 w/ WRONG pass → still lOk (cannot verify)", hR[ "success" ] )

   /* ---- corrupted size: append trailing garbage so filesize != expected ---- */
   hb_FCopy( F_ENC, F_TRUNC )
   hFH := FOPEN( F_TRUNC, FO_READWRITE )
   FSEEK( hFH, 0, FS_END )
   FWRITE( hFH, replicate( chr(0), 100 ) )
   FCLOSE( hFH )
   hR := CDXEX_Check( F_TRUNC, 1 )
   dumpResult( "corrupt L1", hR )
   ok( "corrupt-size L1 → !lOk", ! hR[ "success" ] )

   cleanup()

   OutStd( hb_eol() + ;
           "Tests: " + hb_NToS( s_nT ) + " total | " + ;
           hb_NToS( s_nP ) + " passed | " + ;
           hb_NToS( s_nF ) + " failed" + hb_eol() )
   OutStd( "End test..." + hb_eol() )

   ErrorLevel( iif( s_nF > 0, 1, 0 ) )
RETURN
