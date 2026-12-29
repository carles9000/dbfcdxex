/*-----------------------------------------------------------
  File ......: hbcdxhook.c
  Author.....: Carles Aubia <carles9000@gmail.com>
  Created....: 2026-12-27
  Modified...: 2026-12-27
  Version....: 0.1.0
  Description: Storage + public API for the CDX page hook.
               Isolated TU so dbfcdx1.c can be textually
               included by dbfcdxex1.c (with HB_CDXEX defined)
               without producing duplicate symbols.
  Usage      : See hbcdxhook.h
  Notes      : DBFCDXEX 2.2 — paso 1.
 -----------------------------------------------------------*/

/* #DBFCDXEX 2.2 — hook storage, paso 1 */

#include "hbcdxhook.h"

static HB_CDX_PAGE_HOOK s_pCdxPageHook = NULL;

void hb_cdxPageHookSet( HB_CDX_PAGE_HOOK pHook )
{
   s_pCdxPageHook = pHook;
}

HB_CDX_PAGE_HOOK hb_cdxPageHookGet( void )
{
   return s_pCdxPageHook;
}
