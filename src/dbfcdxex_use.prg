/*-----------------------------------------------------------
  File ......: dbfcdxex_use.prg
  Author.....: Charly 9000
  Created....: 2026-12-19
  Modified...: 2026-12-19
  Version....: 2.1.0
  Description: Single-entry wrapper for the USE preprocessor rule.
               dbUseAreaEx() takes dbUseArea()'s parameters plus
               DBFCDXEX extensions (PASSWORD, WITH AUDIT, INDEX
               list) and dispatches each one when the argument is
               actually provided.  The .ch collapses to one rule.
  Usage      : Called only from the USE expansion in dbfcdxex.ch.
               Also safe to call directly from application code.
  Notes      : Any extension arg passed as NIL is a no-op, so the
               single preprocessor rule always emits the same
               call shape regardless of which clauses the user
               wrote.
 -----------------------------------------------------------*/

#include "common.ch"

/* Pull __CdxexEvalUser into the executable transitively through
 * dbUseAreaEx.  The audit engine in cdxex_audit.c invokes it from C
 * via hb_itemDoC("__CDXEXEVALUSER", ...), which the linker cannot
 * see as a reference.  Any client that links dbUseAreaEx (either
 * through the USE ... WITH AUDIT expansion in dbfcdxex.ch or by
 * calling dbUseAreaEx() directly) also pulls this symbol. */
REQUEST __CdxexEvalUser

FUNCTION dbUseAreaEx( lNewArea, cRdd, cTable, cAlias, lShared, lReadOnly, ;
                      cCodepage, cPassword, lAudit, bAuditBlock, aIndexes )

   /* WITH AUDIT must register BEFORE SELF_OPEN so the RDD caches
    * fAudited on the new work area.  CDXEx_Audit(cTable, NIL) means
    * unregister, so only forward bAuditBlock when the user supplied
    * an actual codeblock. */
   IF ValType( lAudit ) == "L" .AND. lAudit
      IF HB_ISBLOCK( bAuditBlock )
         CDXEx_Audit( cTable, bAuditBlock )
      ELSE
         CDXEx_Audit( cTable )
      ENDIF
   ENDIF

   /* PASSWORD sets a per-operation pending key that overrides the
    * app-wide one set by CDXEx_Setup(). */
   IF HB_ISSTRING( cPassword )
      DbfcdxexSetPendingPass( cPassword )
   ENDIF

   dbUseArea( lNewArea, cRdd, cTable, cAlias, lShared, lReadOnly, cCodepage )

   IF HB_ISARRAY( aIndexes )
      AEval( aIndexes, {| cIdx | iif( ! Empty( cIdx ), dbSetIndex( cIdx ), NIL ) } )
   ENDIF

RETURN NIL
