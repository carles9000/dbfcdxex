/*-----------------------------------------------------------
  File ......: sample02.prg
  Author.....: Charly 9000
  Created....: 2026-12-07
  Modified...: 2026-12-09
  Version....: 1.0.0
  Description: Transparent read/write on an encrypted table. Expects
               clientes.dbf already encrypted (run sample01 first).
               Rebuilds CDX, reads all records, appends a new one,
               seeks via index -- all transparent to application code.
  Usage      : go_msvc64 sample02
  Notes      : Run sample01 first; run sample03 after to decrypt.
 -----------------------------------------------------------*/

REQUEST DBFCDXEX, DBFCDX, DBFFPT
REQUEST FIELDGET, FIELDPUT

#define DB_FILE   "clientes.dbf"
#define DB_CDX    "clientes"
#define DB_ENGINE "aes256"
#define DB_PASS   "Secreto123"

STATIC FUNCTION aStruct()
   RETURN { { "ID",      "N",  4, 0 }, ;
            { "NOMBRE",  "C", 30, 0 }, ;
            { "IMPORTE", "N",  9, 2 } }

STATIC PROCEDURE EnsureEncrypted()
   IF ! FILE( DB_FILE )
      dbCreate( DB_FILE, aStruct(), "DBFCDX" )
      USE ( DB_FILE ) VIA "DBFCDX" EXCLUSIVE NEW
      dbAppend() ; FIELDPUT( 1, 1 ) ; FIELDPUT( 2, "Ana Garcia"    ) ; FIELDPUT( 3, 1500.00 )
      dbAppend() ; FIELDPUT( 1, 2 ) ; FIELDPUT( 2, "Pere Martinez" ) ; FIELDPUT( 3, 2300.50 )
      dbAppend() ; FIELDPUT( 1, 3 ) ; FIELDPUT( 2, "Laia Puig"     ) ; FIELDPUT( 3,  875.25 )
      USE
   ENDIF
   IF ! CDXEX_IsTableEncrypted( DB_FILE )
      DbfcdxexSetup( DB_PASS )
      USE ( DB_FILE ) VIA "DBFCDXEX" EXCLUSIVE NEW
      CDXEX_EncryptTable()
      USE
   ENDIF

PROCEDURE Main()

   ? "=== Sample 02: Transparent read/write on encrypted table ==="
   ?

   EnsureEncrypted()

   /* Step 1: rebuild CDX (EncryptTable removes it) */
   DbfcdxexSetup( DB_PASS )
   USE ( DB_FILE ) VIA "DBFCDXEX" EXCLUSIVE NEW
   INDEX ON FIELDGET( 2 ) TO ( DB_CDX )
   USE

   /* Step 2: open shared and read all records */
   DbfcdxexSetup( DB_PASS )
   USE ( DB_FILE ) VIA "DBFCDXEX" SHARED NEW
   SET ORDER TO 1

   ? CDXEX_Info()
   ? "All records (decrypted transparently):"
   GO TOP
   DO WHILE ! EOF()
      ? "  ID:", FIELDGET(1), "  NOMBRE:", ALLTRIM( FIELDGET(2) ), "  IMPORTE:", FIELDGET(3)
      SKIP
   ENDDO
   USE

   /* Step 3: append a record and verify via SEEK */
   DbfcdxexSetup( DB_PASS )
   USE ( DB_FILE ) VIA "DBFCDXEX" EXCLUSIVE NEW
   SET ORDER TO 1
   dbAppend()
   FIELDPUT( 1, 4 )
   FIELDPUT( 2, "Joan Soler" )
   FIELDPUT( 3, 3100.00 )
   dbCommit()

   ? "After append -- SEEK 'Joan Soler':"
   DBSEEK( "Joan Soler" )
   IF FOUND()
      ? "  Found:", FIELDGET(1), ALLTRIM( FIELDGET(2) ), FIELDGET(3)
   ELSE
      ? "  NOT found."
   ENDIF
   USE

   ?
   ? "Run sample03 to decrypt the table back to plain."

   dbCloseAll()
   inkey(0)

RETURN
