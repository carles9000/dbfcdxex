/*-----------------------------------------------------------
  File ......: sample08.prg
  Author.....: Charly 9000
  Created....: 2026-12-08
  Modified...: 2026-12-09
  Version....: 1.0.0
  Description: Creates a plain DBF/FPT/CDX under samples/data/ with
               all common field types (C, N, D, L, M), fills it with
               100 records, copies it to a second name, encrypts the
               copy in-place, and reports the on-disk sizes.
               ADS-like format: encrypted size must equal plain size.
  Usage      : go_msvc64 sample08
  Notes      : Memo content is variable-length to exercise FPT.
 -----------------------------------------------------------*/

REQUEST DBFCDXEX, DBFCDX, DBFFPT
REQUEST FIELDGET, FIELDPUT

#define DB_DIR     "data"
#define DB_PLAIN   "data\emp_plain.dbf"
#define DB_ENC     "data\emp_enc.dbf"
#define DB_ENGINE  "aes256"
#define DB_PASS    "Sample08Password"
#define N_RECORDS  100

STATIC FUNCTION aStruct()
   RETURN { { "ID",      "N",  5, 0 }, ;
            { "NAME",    "C", 30, 0 }, ;
            { "SALARY",  "N", 10, 2 }, ;
            { "BIRTH",   "D",  8, 0 }, ;
            { "ACTIVE",  "L",  1, 0 }, ;
            { "NOTES",   "M", 10, 0 } }

STATIC FUNCTION padLeft( cText, nLen, cPad )
   LOCAL n := nLen - Len( cText )
   IF n <= 0
      RETURN cText
   ENDIF
   RETURN Replicate( cPad, n ) + cText

STATIC FUNCTION sizeTable( cDbf )
   LOCAL cFpt := hb_FNameExtSet( cDbf, ".fpt" )
   LOCAL cCdx := hb_FNameExtSet( cDbf, ".cdx" )
   LOCAL nDbf := iif( hb_FileExists( cDbf ), hb_FSize( cDbf ), 0 )
   LOCAL nFpt := iif( hb_FileExists( cFpt ), hb_FSize( cFpt ), 0 )
   LOCAL nCdx := iif( hb_FileExists( cCdx ), hb_FSize( cCdx ), 0 )
   RETURN { nDbf, nFpt, nCdx }

STATIC PROCEDURE cleanup()
   LOCAL aExt := { ".dbf", ".fpt", ".cdx" }
   LOCAL c, f
   FOR EACH f IN { DB_PLAIN, DB_ENC }
      FOR EACH c IN aExt
         IF hb_FileExists( hb_FNameExtSet( f, c ) )
            FERASE( hb_FNameExtSet( f, c ) )
         ENDIF
      NEXT
   NEXT
RETURN

STATIC PROCEDURE fillTable( nCount )
   LOCAL i, cName, cNote
   FOR i := 1 TO nCount
      dbAppend()
      cName := "Employee " + padLeft( hb_NToS( i ), 4, "0" )
      cNote := "Record " + hb_NToS( i ) + " notes: " + ;
               Replicate( "ABCDEFGHIJ", ( i % 10 ) + 1 )
      FIELDPUT( 1, i )
      FIELDPUT( 2, cName )
      FIELDPUT( 3, 1000 + ( i * 37.25 ) )
      FIELDPUT( 4, hb_SToD( "19700101" ) + ( i * 93 ) )
      FIELDPUT( 5, ( i % 2 ) == 0 )
      FIELDPUT( 6, cNote )
   NEXT
RETURN

STATIC PROCEDURE reportSize( cLabel, aSize )
   LOCAL nTotal := aSize[ 1 ] + aSize[ 2 ] + aSize[ 3 ]
   OutStd( "  " + PadR( cLabel, 14 ) + ;
           " dbf=" + padLeft( hb_NToS( aSize[ 1 ] ), 8, " " ) + ;
           " fpt=" + padLeft( hb_NToS( aSize[ 2 ] ), 8, " " ) + ;
           " cdx=" + padLeft( hb_NToS( aSize[ 3 ] ), 8, " " ) + ;
           " total=" + padLeft( hb_NToS( nTotal ), 10, " " ) + ;
           hb_eol() )
RETURN

PROCEDURE Main()

   LOCAL aPlainSize, aEncSize
   LOCAL lPassed := .T.

   OutStd( "=== Sample 08: all-types table + encrypt + size compare ===" + hb_eol() )

   /* Ensure data directory exists */
   IF ! hb_DirExists( DB_DIR )
      hb_DirCreate( DB_DIR )
   ENDIF

   cleanup()

   /* Step 1: create plain table and fill with 100 records ---------- */
   OutStd( hb_eol() + "Step 1: creating plain table with 100 records..." + hb_eol() )
   dbCreate( DB_PLAIN, aStruct(), "DBFCDX" )
   USE ( DB_PLAIN ) VIA "DBFCDX" EXCLUSIVE NEW ALIAS emp
   fillTable( N_RECORDS )
   emp->( dbCommit() )
   emp->( dbCloseArea() )
   OutStd( "  plain table ready: " + DB_PLAIN + hb_eol() )

   /* Step 2: copy to a second name (plain -> plain) ---------------- */
   OutStd( hb_eol() + "Step 2: copying " + DB_PLAIN + " -> " + DB_ENC + "..." + hb_eol() )
   USE ( DB_PLAIN ) VIA "DBFCDX" EXCLUSIVE NEW ALIAS src
   __dbCopy( DB_ENC, , , , , , , "DBFCDX" )
   src->( dbCloseArea() )
   OutStd( "  copy created: " + DB_ENC + hb_eol() )

   /* Step 3: encrypt the copy in-place via DBFCDXEX ---------------- */
   OutStd( hb_eol() + "Step 3: encrypting " + DB_ENC + " with aes256..." + hb_eol() )
   DbfcdxexSetup( DB_PASS )
   USE ( DB_ENC ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS enc
   CDXEX_EncryptTable()
   OutStd( "  " + CDXEX_Info() + hb_eol() )
   enc->( dbCloseArea() )

   /* Step 4: measure and compare ---------------------------------- */
   OutStd( hb_eol() + "Step 4: on-disk sizes (bytes)" + hb_eol() )
   aPlainSize := sizeTable( DB_PLAIN )
   aEncSize   := sizeTable( DB_ENC )
   reportSize( "plain",     aPlainSize )
   reportSize( "encrypted", aEncSize )

   OutStd( hb_eol() + "Size verification (ADS-like: identical on-disk layout):" + hb_eol() )
   IF aPlainSize[ 1 ] == aEncSize[ 1 ]
      OutStd( "  PASS dbf size matches (" + hb_NToS( aPlainSize[ 1 ] ) + " bytes)" + hb_eol() )
   ELSE
      OutStd( "  FAIL dbf size differs: plain=" + hb_NToS( aPlainSize[ 1 ] ) + ;
              " enc=" + hb_NToS( aEncSize[ 1 ] ) + hb_eol() )
      lPassed := .F.
   ENDIF
   IF aPlainSize[ 2 ] == aEncSize[ 2 ]
      OutStd( "  PASS fpt size matches (" + hb_NToS( aPlainSize[ 2 ] ) + " bytes)" + hb_eol() )
   ELSE
      OutStd( "  FAIL fpt size differs: plain=" + hb_NToS( aPlainSize[ 2 ] ) + ;
              " enc=" + hb_NToS( aEncSize[ 2 ] ) + hb_eol() )
      lPassed := .F.
   ENDIF

   /* Step 5: read back encrypted to prove integrity --------------- */
   OutStd( hb_eol() + "Step 5: reading back encrypted table..." + hb_eol() )
   DbfcdxexSetup( DB_PASS )
   USE ( DB_ENC ) VIA "DBFCDXEX" SHARED NEW ALIAS enc
   enc->( dbGoTo( 50 ) )
   OutStd( "  record 50: ID=" + hb_NToS( enc->ID ) + ;
           "  NAME=" + AllTrim( enc->NAME ) + ;
           "  ACTIVE=" + iif( enc->ACTIVE, ".T.", ".F." ) + hb_eol() )
   OutStd( "  record 50 notes length: " + hb_NToS( Len( enc->NOTES ) ) + " bytes" + hb_eol() )
   enc->( dbCloseArea() )

   OutStd( hb_eol() + ;
           "Tests: 2 total | " + iif( lPassed, "2", "0" ) + " passed | " + ;
           iif( lPassed, "0", "2" ) + " failed" + hb_eol() )
   OutStd( "End sample08..." + hb_eol() )

   ErrorLevel( iif( lPassed, 0, 1 ) )
RETURN
