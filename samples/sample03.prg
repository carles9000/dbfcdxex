/*-----------------------------------------------------------
  File ......: sample03.prg
  Author.....: Charly 9000
  Created....: 2026-12-07
  Modified...: 2026-12-09
  Version....: 1.0.0
  Description: Decrypt an encrypted table back to plain DBF using
               CDXEX_DecryptTable(). Re-opens as plain DBFCDX after
               and verifies all records are readable without password.
  Usage      : go_msvc64 sample03
  Notes      : Run sample02 first. Leaves clientes.dbf as plain DBF.
 -----------------------------------------------------------*/

REQUEST DBFCDXEX, DBFCDX, DBFFPT
REQUEST FIELDGET, FIELDPUT

#define DB_FILE   "clientes.dbf"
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

   ? "=== Sample 03: Decrypt table back to plain DBF ==="
   ?

   EnsureEncrypted()

   ? "IsEncrypted (before):", CDXEX_IsTableEncrypted( DB_FILE )

   /* Step 1 + 2: open via DBFCDXEX and decrypt */
   DbfcdxexSetup( DB_PASS )
   USE ( DB_FILE ) VIA "DBFCDXEX" EXCLUSIVE NEW

   ? "Info (before decrypt):", CDXEX_Info()

   IF ! CDXEX_IsTableEncrypted()
      ? "Table is already plaintext."
   ELSE
      IF CDXEX_DecryptTable()
         ? "Table decrypted successfully."
      ELSE
         ? "ERROR: decryption failed."
      ENDIF
   ENDIF

   ? "Info (after  decrypt):", CDXEX_Info()
   USE

   ? "IsEncrypted (after) :", CDXEX_IsTableEncrypted( DB_FILE )
   ?

   /* Step 3: open as plain DBFCDX -- no password needed */
   USE ( DB_FILE ) VIA "DBFCDX" SHARED NEW
   ? "Plain DBFCDX access -- all records:"
   GO TOP
   DO WHILE ! EOF()
      ? "  ID:", FIELDGET(1), "  NOMBRE:", ALLTRIM( FIELDGET(2) ), "  IMPORTE:", FIELDGET(3)
      SKIP
   ENDDO
   USE

   IF FILE( DB_FILE ) ; FERASE( DB_FILE ) ; ENDIF

   dbCloseAll()
   inkey(0)

RETURN
