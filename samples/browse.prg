/*-----------------------------------------------------------
  File ......: sample01.prg
  Author.....: Charly 9000
  Created....: 2026-12-11  
  Version....: 1.0.0
  Description: Simple browse example                                  
 -----------------------------------------------------------*/
#include "dbfcdxex.ch"

#define DB_DIR     "data"
#define DB_TBL     "data/browse.dbf"
#define DB_PASS    "Browse123"
#define N_RECORDS  100

REQUEST DBFCDXEX, DBFCDX

FUNCTION main()         
   
   CLS 
   
   CDXEx_Setup( DB_PASS )
   
   BuildTable()     
   
   @0,1 SAY 'Table processed                   => ' + DB_TBL
   @1,1 SAY 'CDXEX_Version()                   => ' + CDXEX_Version()
   @2,1 SAY 'CDXEX_IsTableEncrypted( DB_TBL )  => ' + IF( CDXEX_IsTableEncrypted( DB_TBL ), 'Yes', 'No' )
   @3,1 SAY 'CDXEX_IsOurSign( DB_TBL )         => ' + IF( CDXEX_IsOurSign( DB_TBL ), 'Yes', 'No' )
   @4,1 SAY 'CDXEX_Check( DB_TBL, 1 )          => ' + hb_ValToExp( CDXEX_Check( DB_TBL, 1 ) )
   @5,1 SAY 'CDXEX_Check( DB_TBL, 2, DB_PASS ) => ' + hb_ValToExp( CDXEX_Check( DB_TBL, 2, DB_PASS ) )
   @6,1 SAY 'CDXEX_Check( DB_TBL, 2, "WRONG" ) => ' + hb_ValToExp( CDXEX_Check( DB_TBL, 2, 'WRONG' ) )
   @7,1 SAY 'CDXEX_Info() (before open)        => ' + CDXEX_Info()

   USE ( DB_TBL ) VIA 'DBFCDXEX' EXCLUSIVE NEW ALIAS enc PASSWORD DB_PASS

   @8,1 SAY 'CDXEX_Info()                      => ' + CDXEX_Info()

   Browse( 10, 1, 24, 76 )         
   
   enc->( dbCloseArea() )   
   
   CLS   

retu nil 

// ------------------------------------------------------------ //

STATIC FUNCTION BuildTable()

   IF ! hb_DirExists( DB_DIR )
      hb_DirCreate( DB_DIR )
   ENDIF
   
   IF ! hb_FileExists( DB_TBL )   

      dbCreate( DB_TBL, aStruct(), "DBFCDXEX" )            

      USE ( DB_TBL ) VIA "DBFCDXEX" EXCLUSIVE NEW ALIAS enc  

      fillTable( N_RECORDS )      
   
      enc->( dbCloseArea() )  
      
   ENDIF 
   
RETURN NIL 
      
// ------------------------------------------------------------ //

STATIC FUNCTION aStruct()

RETURN { { "ID",     "N",  5, 0 }, ;
         { "NAME",   "C", 30, 0 }, ;
         { "SALARY", "N", 10, 2 }, ;
         { "BIRTH",  "D",  8, 0 }, ;
         { "ACTIVE", "L",  1, 0 } }

// ------------------------------------------------------------ //

STATIC PROCEDURE fillTable( nCount )
   LOCAL i
   
   FOR i := 1 TO nCount
      dbAppend()
      FIELDPUT( 1, i )
      FIELDPUT( 2, "Employee " + PadL( hb_NToS( i ), 4, "0" ) )
      FIELDPUT( 3, 1000 + ( i * 37.25 ) )
      FIELDPUT( 4, hb_SToD( "19700101" ) + ( i * 93 ) )
      FIELDPUT( 5, ( i % 2 ) == 0 )
   NEXT
   
   dbCommit()
   
RETURN 