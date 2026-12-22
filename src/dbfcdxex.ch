/* Pull the Harbour-level helpers into the executable from the
 * static library.  REQUEST at header level propagates to every
 * .prg that includes dbfcdxex.ch. */
REQUEST __CdxexEvalUser
REQUEST DBUSEAREAEX

/*-----------------------------------------------------------
  File ......: dbfcdxex.ch
  Author.....: Charly 9000
  Created....: 2026-12-08
  Modified...: 2026-12-19
  Version....: 2.1.0
  Description: DBFCDXEX preprocessor extensions.
               Single USE rule — PASSWORD, WITH AUDIT and INDEX
               are collected as named clauses and dispatched by
               dbUseAreaEx().  Plain USE (no extensions) falls
               through to std.ch unchanged.
  Usage      : #include "dbfcdxex.ch"
  Notes      : Newest rule wins, so this rule is tried before the
               std.ch USE one.  All condicionality lives in
               dbUseAreaEx(), not in the preprocessor — the PP
               emits the same call shape regardless of which
               optional clauses the user writes.
 -----------------------------------------------------------*/

#command USE <(db)> [VIA <rdd>] [ALIAS <a>] [<nw: NEW>] ;
            [<ex: EXCLUSIVE>] [<sh: SHARED>] [<ro: READONLY>] ;
            [CODEPAGE <cp>] [INDEX <(index1)> [, <(indexN)>]] ;
            [PASSWORD <pw>] [<_a_: WITH AUDIT> [<bBlock>]] => ;
         dbUseAreaEx( <.nw.>, <rdd>, <(db)>, <(a)>, ;
                      iif( <.sh.> .OR. <.ex.>, ! <.ex.>, NIL ), <.ro.>, <cp>, ;
                      <pw>, <._a_.>, <bBlock>, ;
                      { [<(index1)>] [, <(indexN)>] } )
