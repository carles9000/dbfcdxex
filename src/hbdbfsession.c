/*-----------------------------------------------------------
  File ......: hbdbfsession.c
  Author.....: Carles Aubia <carles9000@gmail.com>
  Created....: 2026-12-28
  Modified...: 2026-12-28
  Version....: 0.1.0
  Description: Storage + public API for the DBF audit session
               identity hook.  Isolated TU to mirror hbcdxhook.c,
               hbdbfhook.c and hbcdxsort.c.
  Usage      : See hbdbfsession.h
  Notes      : DBFCDXEX 2.2 — paso 5.
 -----------------------------------------------------------*/

/* #DBFCDXEX 2.2 — session hook storage, paso 5 */

#include "hbdbfsession.h"

static HB_DBF_SESSION_HOOK s_pDbfSessionHook = NULL;

void hb_dbfSessionHookSet( HB_DBF_SESSION_HOOK pHook )
{
   s_pDbfSessionHook = pHook;
}

HB_DBF_SESSION_HOOK hb_dbfSessionHookGet( void )
{
   return s_pDbfSessionHook;
}
