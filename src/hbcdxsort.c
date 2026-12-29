/*-----------------------------------------------------------
  File ......: hbcdxsort.c
  Author.....: Carles Aubia <carles9000@gmail.com>
  Created....: 2026-12-27
  Modified...: 2026-12-27
  Version....: 0.1.0
  Description: Storage + public API for the CDX sort-temp hook.
               Isolated TU to mirror hbcdxhook.c and hbdbfhook.c.
  Usage      : See hbcdxsort.h
  Notes      : DBFCDXEX 2.2 — paso 4.
 -----------------------------------------------------------*/

/* #DBFCDXEX 2.2 — hook storage, paso 4 */

#include "hbcdxsort.h"

static HB_CDX_SORT_HOOK s_pCdxSortHook = NULL;

void hb_cdxSortHookSet( HB_CDX_SORT_HOOK pHook )
{
   s_pCdxSortHook = pHook;
}

HB_CDX_SORT_HOOK hb_cdxSortHookGet( void )
{
   return s_pCdxSortHook;
}
