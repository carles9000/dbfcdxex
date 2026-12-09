/*-----------------------------------------------------------
  File ......: dbfcdxex.ch
  Author.....: Charly 9000
  Created....: 2026-12-08
  Modified...: 2026-12-08
  Version....: 1.0.0
  Description: DBFCDXEX preprocessor extensions.
               Adds the PASSWORD clause to the USE command so a
               single table can be opened with a key different from
               the application-wide one set by DbfcdxexSetup().
  Usage      : #include "dbfcdxex.ch"
  Notes      : Additive -- std.ch USE (without PASSWORD) still matches
               and is handled unchanged.  Newest rule wins, so these
               rules are tried before the std.ch one.
 -----------------------------------------------------------*/

/* USE <db> ... PASSWORD <pw>  -- PASSWORD at the end of the clause list */
#command USE <(db)> [VIA <rdd>] [ALIAS <a>] [<nw: NEW>] ;
            [<ex: EXCLUSIVE>] [<sh: SHARED>] [<ro: READONLY>] ;
            [CODEPAGE <cp>] [INDEX <(index1)> [, <(indexN)>]] ;
            PASSWORD <pw> => ;
         DbfcdxexSetPendingPass( <pw> ) ;;
         dbUseArea( <.nw.>, <rdd>, <(db)>, <(a)>, ;
                    iif( <.sh.> .OR. <.ex.>, ! <.ex.>, NIL ), <.ro.> [, <cp>] ) ;
         [; dbSetIndex( <(index1)> )] ;
         [; dbSetIndex( <(indexN)> )]

/* USE <db> VIA <rdd> PASSWORD <pw> ...  -- PASSWORD right after VIA */
#command USE <(db)> VIA <rdd> PASSWORD <pw> [ALIAS <a>] [<nw: NEW>] ;
            [<ex: EXCLUSIVE>] [<sh: SHARED>] [<ro: READONLY>] ;
            [CODEPAGE <cp>] [INDEX <(index1)> [, <(indexN)>]] => ;
         DbfcdxexSetPendingPass( <pw> ) ;;
         dbUseArea( <.nw.>, <rdd>, <(db)>, <(a)>, ;
                    iif( <.sh.> .OR. <.ex.>, ! <.ex.>, NIL ), <.ro.> [, <cp>] ) ;
         [; dbSetIndex( <(index1)> )] ;
         [; dbSetIndex( <(indexN)> )]
