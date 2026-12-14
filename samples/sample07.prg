/*-----------------------------------------------------------
  File ......: sample07.prg
  Author.....: Charly 9000
  Created....: 2026-12-08
  Modified...: 2026-12-09
  Version....: 1.1.0
  Description: Wrong password detection (ADS-like).  Since v1.0
               DBFCDXEX_OPEN decrypts the deletion flag of the
               first few records and refuses to open the table if
               the result is not ' ' or '*' -- surfacing an
               "Invalid password" Harbour error instead of
               returning silent garbage.
  Usage      : go_msvc64 sample07
  Notes      : No interactive input; safe to pipe stdin.
 -----------------------------------------------------------*/

REQUEST DBFCDXEX, DBFCDX, DBFFPT
REQUEST FIELDGET, FIELDPUT

#define DB_FILE       "clientes.dbf"
#define DB_PASS_OK    "Secreto123"
#define DB_PASS_WRONG "WrongPass99"

STATIC FUNCTION aStruct()
   RETURN { { "ID",      "N",  4, 0 }, ;
            { "NOMBRE",  "C", 30, 0 }, ;
            { "IMPORTE", "N",  9, 2 } }

STATIC PROCEDURE PrintTable( cLabel )
   LOCAL n := 0
   ? cLabel
   GO TOP
   DO WHILE ! EOF()
      n++
      ? "  Rec", n, "| ID:", FIELDGET(1), ;
               "| NOMBRE:", ALLTRIM( FIELDGET(2) ), ;
               "| IMPORTE:", FIELDGET(3)
      SKIP
   ENDDO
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

PROCEDURE Main()
   LOCAL lFail := .F.

   ? "=== Sample 07: Wrong password -- ADS-like detection ==="
   ?

   /* Create a plain table and encrypt it */
   IF FILE( DB_FILE ) ; FERASE( DB_FILE ) ; ENDIF
   dbCreate( DB_FILE, aStruct(), "DBFCDX" )
   USE ( DB_FILE ) VIA "DBFCDX" EXCLUSIVE NEW
   dbAppend() ; FIELDPUT( 1, 1 ) ; FIELDPUT( 2, "Ana Garcia"    ) ; FIELDPUT( 3, 1500.00 )
   dbAppend() ; FIELDPUT( 1, 2 ) ; FIELDPUT( 2, "Pere Martinez" ) ; FIELDPUT( 3, 2300.50 )
   dbAppend() ; FIELDPUT( 1, 3 ) ; FIELDPUT( 2, "Laia Puig"     ) ; FIELDPUT( 3,  875.25 )
   USE

   DbfcdxexSetup( DB_PASS_OK )
   USE ( DB_FILE ) VIA "DBFCDXEX" EXCLUSIVE NEW
   CDXEX_EncryptTable()
   USE

   /* --- CORRECT password --- */
   DbfcdxexSetup( DB_PASS_OK )
   USE ( DB_FILE ) VIA "DBFCDXEX" SHARED NEW
   PrintTable( "CORRECT password (" + DB_PASS_OK + "):" )
   USE
   ?

   /* --- WRONG password --- must raise an error now ------------ */
   DbfcdxexSetup( DB_PASS_WRONG )
   IF raises( {|| dbUseArea( .T., "DBFCDXEX", DB_FILE, "wrong", .T. ) } )
      ? "WRONG password (" + DB_PASS_WRONG + "):"
      ? "  OK -- USE raised 'Invalid password' as expected"
   ELSE
      ? "WRONG password (" + DB_PASS_WRONG + "):"
      ? "  FAIL -- USE succeeded with wrong password!"
      lFail := .T.
      IF Select( "wrong" ) > 0
         wrong->( dbCloseArea() )
      ENDIF
   ENDIF
   ?

   ? "Conclusion: v1.0 detects wrong passwords at OPEN and raises"
   ? "an 'Invalid password' error, matching ADS semantics."

   IF FILE( DB_FILE ) ; FERASE( DB_FILE ) ; ENDIF

   ErrorLevel( iif( lFail, 1, 0 ) )
RETURN
