/*-----------------------------------------------------------
  File ......: hbdbfhook.c
  Author.....: Carles Aubia <carles9000@gmail.com>
  Created....: 2026-12-27
  Modified...: 2026-12-27
  Version....: 0.1.0
  Description: Storage + public API for the DBF/FPT data hook.
               Isolated TU to mirror hbcdxhook.c.
  Usage      : See hbdbfhook.h
  Notes      : DBFCDXEX 2.2 — paso 3.
 -----------------------------------------------------------*/

/* #DBFCDXEX 2.2 — hook storage, paso 3 */

#include "hbdbfhook.h"

static HB_DBF_DATA_HOOK s_pDbfDataHook = NULL;

void hb_dbfDataHookSet( HB_DBF_DATA_HOOK pHook )
{
   s_pDbfDataHook = pHook;
}

HB_DBF_DATA_HOOK hb_dbfDataHookGet( void )
{
   return s_pDbfDataHook;
}
