/*-----------------------------------------------------------
  File ......: cdxex_audit_eval.prg
  Author.....: Charly 9000
  Created....: 2026-12-16
  Modified...: 2026-12-16
  Version....: 2.0.0
  Description: Sprint 6 user-codeblock safety wrapper for the
               DBFCDXEX 2.0 audit engine.  Every user codeblock
               (trigger, CDXEx_AuditUser() dynamic block, USER
               sink) is evaluated through __CdxexEvalUser() so
               that:
                 - The caller's selected work area is restored,
                   even if the block raises an error.
                 - Errors inside the block are captured and
                   translated into a { lOk = .F., cReason }
                   return value (never propagated to the RDD).
                 - A trigger that returns a non-logical is
                   treated as a user bug (lOk = .F.).
  Usage      : Called only from src/cdxex_audit.c.  Do not use
               from application code.
  Notes      : Keeping this helper at Harbour level sidesteps
               the complexity of C-level BEGIN SEQUENCE
               envelopes around hb_itemDo().
 -----------------------------------------------------------*/

#include "common.ch"
#include "error.ch"

FUNCTION __CdxexEvalUser( bBlock, hEvent, lWantLogical, lWithEvent )

   LOCAL nArea := Select()
   LOCAL xRet
   LOCAL oErr
   LOCAL aResult := { .F., "unknown" }

   IF ! HB_ISBLOCK( bBlock )
      RETURN { .F., "not a codeblock" }
   ENDIF

   BEGIN SEQUENCE WITH {| e | Break( e ) }

      IF lWithEvent
         xRet := Eval( bBlock, hEvent )
      ELSE
         xRet := Eval( bBlock )
      ENDIF

      IF lWantLogical .AND. ! HB_ISLOGICAL( xRet )
         aResult := { .F., "non-logical return" }
      ELSE
         aResult := { .T., xRet }
      ENDIF

   RECOVER USING oErr

      aResult := { .F., ;
         iif( HB_ISOBJECT( oErr ) .AND. ! Empty( oErr:description ), ;
              oErr:description, "codeblock raised an error" ) }

   END SEQUENCE

   /* Restore caller's area in *every* path (success, non-logical, error). */
   IF nArea > 0 .AND. Select() != nArea
      dbSelectArea( nArea )
   ENDIF

RETURN aResult
