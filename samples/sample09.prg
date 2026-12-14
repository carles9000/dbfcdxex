/*-----------------------------------------------------------
  File ......: sample09.prg
  Author.....: Charly 9000
  Created....: 2026-12-08
  Modified...: 2026-12-09
  Version....: 1.0.0
  Description: Smoke test for CDXEX_IsOurSign(): distinguish our
               encrypted tables from plain DBF and from "encrypted
               but not ours" (ADS-like marker without our salt).
  Usage      : go_msvc64 sample09
 -----------------------------------------------------------*/

REQUEST DBFCDXEX, DBFCDX, DBFFPT

#include "fileio.ch"

#define F_PLAIN    "t_sig_plain.dbf"
#define F_OURS     "t_sig_ours.dbf"
#define F_ADSLIKE  "t_sig_ads.dbf"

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
   RETURN { { "ID", "N", 4, 0 }, { "NM", "C", 10, 0 } }

STATIC PROCEDURE cleanup()
   LOCAL c, f
   FOR EACH f IN { F_PLAIN, F_OURS, F_ADSLIKE }
      FOR EACH c IN { ".dbf", ".fpt", ".cdx" }
         IF hb_FileExists( hb_FNameExtSet( f, c ) )
            FERASE( hb_FNameExtSet( f, c ) )
         ENDIF
      NEXT
   NEXT
RETURN

PROCEDURE Main()
   LOCAL hFH, cBuf

   OutStd( "=== CDXEX_IsOurSign smoke test ===" + hb_eol() )
   cleanup()

   /* 1) plain table */
   dbCreate( F_PLAIN, aStruct(), "DBFCDX" )
   ok( "plain: IsTableEncrypted = .F.", ! CDXEX_IsTableEncrypted( F_PLAIN ) )
   ok( "plain: IsOurSign       = .F.", ! CDXEX_IsOurSign( F_PLAIN ) )

   /* 2) our encrypted table */
   DbfcdxexSetup( "Secret123" )
   dbCreate( F_OURS, aStruct(), "DBFCDXEX" )
   ok( "ours : IsTableEncrypted = .T.",   CDXEX_IsTableEncrypted( F_OURS ) )
   ok( "ours : IsOurSign       = .T.",   CDXEX_IsOurSign( F_OURS ) )

   /* 3) ADS-like fake: plain table + manually flip bit 0x02 at byte 0x16
    *    (our marker offset in the DBF header), but leave the salt zone
    *    (0x0C..0x15) at zero so IsOurSign() still rejects it. */
   hb_FCopy( F_PLAIN, F_ADSLIKE )
   hFH := FOPEN( F_ADSLIKE, FO_READWRITE )
   FSEEK( hFH, 0x16 )
   cBuf := SPACE( 1 )
   FREAD( hFH, @cBuf, 1 )
   cBuf := Chr( hb_BitOr( Asc( cBuf ), 0x02 ) )
   FSEEK( hFH, 0x16 )
   FWRITE( hFH, cBuf, 1 )
   FCLOSE( hFH )
   ok( "adsl : IsTableEncrypted = .T.",   CDXEX_IsTableEncrypted( F_ADSLIKE ) )
   ok( "adsl : IsOurSign       = .F.", ! CDXEX_IsOurSign( F_ADSLIKE ) )

   cleanup()

   OutStd( hb_eol() + ;
           "Tests: " + hb_NToS( s_nT ) + " total | " + ;
           hb_NToS( s_nP ) + " passed | " + ;
           hb_NToS( s_nF ) + " failed" + hb_eol() )
   OutStd( "End test..." + hb_eol() )

   ErrorLevel( iif( s_nF > 0, 1, 0 ) )
RETURN
