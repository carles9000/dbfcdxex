/*-----------------------------------------------------------
  File ......: sample20_glue.c
  Author.....: Charly 9000
  Created....: 2026-12-29
  Modified...: 2026-12-29
  Version....: 1.0.0
  Description: C glue for sample20.prg -- toy stream-cipher
               encryption on top of the DBFCDXEX 2.2 public
               hook API.  Encrypts CDX index pages with a
               reduced-round ChaCha-like keystream, so writing
               an index with the hook active yields ciphertext
               on disk, and reading with the hook uninstalled
               returns garbage.  Companion to sample19 which
               only logs; sample20 transforms.
  Usage      : Linked into sample20.exe (see sample20.hbp).
               Driven from Harbour via:
                 SAMPLE20_SET_PASSWORD( cPass )  -> lOK
                 SAMPLE20_INSTALL_HOOKS()        -> lOK
                 SAMPLE20_UNINSTALL_HOOKS()      -> lOK
                 SAMPLE20_COUNTERS()             -> { calls, bytes }
                 SAMPLE20_RESET_COUNTERS()
  Notes      : THIS IS A TOY CIPHER.  Round count is reduced
               (8 rounds), key derivation is trivial (cyclic
               byte-mix, not PBKDF2), there is no authentication,
               and keystream collides across indexes that share
               ulPage values with the same key.  Do NOT use in
               production.  DBFCDXEX itself ships AES-CTR with
               per-file salt, PBKDF2 derivation and a header
               canary -- see src/cdxex_engine.* for the real
               implementation.  This sample exists to show that
               the 2.2 hook surface is enough to plug ANY cipher
               in, with the RDD completely unaware.
 -----------------------------------------------------------*/

#include <string.h>

#include "hbapi.h"
#include "hbapiitm.h"

#include "hbcdxhook.h"

/* --------- toy stream cipher: 8-round ChaCha-like keystream ---------- */

#define ROTL32( v, n )  ( ( ( v ) << ( n ) ) | ( ( v ) >> ( 32 - ( n ) ) ) )

#define QR( a, b, c, d )                      \
   do {                                       \
      a += b; d ^= a; d = ROTL32( d, 16 );    \
      c += d; b ^= c; b = ROTL32( b, 12 );    \
      a += b; d ^= a; d = ROTL32( d,  8 );    \
      c += d; b ^= c; b = ROTL32( b,  7 );    \
   } while( 0 )

static HB_U32  s_key[ 8 ];
static HB_BOOL s_fKeySet = HB_FALSE;

/* one 64-byte keystream block from ( key, nonce, counter ). */
static void chacha_block( HB_U32 nonce, HB_U32 counter, HB_BYTE out[ 64 ] )
{
   HB_U32 s[ 16 ], x[ 16 ];
   int i;

   /* ChaCha constants "expand 32-byte k" */
   s[  0 ] = 0x61707865; s[  1 ] = 0x3320646e;
   s[  2 ] = 0x79622d32; s[  3 ] = 0x6b206574;
   for( i = 0; i < 8; i++ )
      s[ 4 + i ] = s_key[ i ];
   s[ 12 ] = counter;
   s[ 13 ] = nonce;
   s[ 14 ] = 0;
   s[ 15 ] = 0;

   memcpy( x, s, sizeof( x ) );
   /* 4 double-rounds = 8 rounds (ChaCha20 does 10). */
   for( i = 0; i < 4; i++ )
   {
      QR( x[ 0 ], x[ 4 ], x[  8 ], x[ 12 ] );
      QR( x[ 1 ], x[ 5 ], x[  9 ], x[ 13 ] );
      QR( x[ 2 ], x[ 6 ], x[ 10 ], x[ 14 ] );
      QR( x[ 3 ], x[ 7 ], x[ 11 ], x[ 15 ] );
      QR( x[ 0 ], x[ 5 ], x[ 10 ], x[ 15 ] );
      QR( x[ 1 ], x[ 6 ], x[ 11 ], x[ 12 ] );
      QR( x[ 2 ], x[ 7 ], x[  8 ], x[ 13 ] );
      QR( x[ 3 ], x[ 4 ], x[  9 ], x[ 14 ] );
   }
   for( i = 0; i < 16; i++ )
      x[ i ] += s[ i ];
   memcpy( out, x, 64 );
}

/* in-place XOR of nSize bytes with keystream( ulPage, counter ). */
static void crypt_stream( HB_ULONG ulPage, HB_BYTE * pBuf, HB_SIZE nSize )
{
   HB_BYTE  ks[ 64 ];
   HB_U32   ctr = 0;
   HB_SIZE  i, take;

   while( nSize > 0 )
   {
      chacha_block( ( HB_U32 ) ulPage, ctr++, ks );
      take = nSize < 64 ? nSize : 64;
      for( i = 0; i < take; i++ )
         pBuf[ i ] ^= ks[ i ];
      pBuf  += take;
      nSize -= take;
   }
}

/* Trivial key derivation: cyclic byte-mix of the password.  Documented
 * toy -- the real lib uses PBKDF2-SHA256 with per-file salt. */
static void derive_key( const char * pass )
{
   HB_BYTE  k[ 32 ];
   HB_SIZE  plen = strlen( pass ), i;

   if( plen == 0 )
      plen = 1;   /* avoid div-by-zero on empty pass */

   for( i = 0; i < 32; i++ )
      k[ i ] = ( HB_BYTE ) ( pass[ i % plen ] ^ ( HB_BYTE ) ( 0xA5 + i ) );

   memcpy( s_key, k, 32 );
   s_fKeySet = HB_TRUE;
}

/* --------- hook state ------------------------------------------------- */

static HB_SIZE           s_nCalls = 0;
static HB_SIZE           s_nBytes = 0;
static HB_CDX_PAGE_HOOK  s_pPagePrev = NULL;
static HB_BOOL           s_fInstalled = HB_FALSE;

/* CDX page hook.
 *   fWrite=TRUE : pBuf is cleartext, we encrypt in place before the RDD writes.
 *   fWrite=FALSE: pBuf is ciphertext just read, we decrypt in place.
 * Note: deliberately does NOT chain to the previous hook -- this sample
 * replaces whatever was there (including DBFCDXEX's own crypto) to keep
 * the "one cipher, one hook" demo clean. */
static HB_BOOL xor_pageHook( void *    pCdxIndex,
                             HB_ULONG  ulPage,
                             HB_BYTE * pBuf,
                             HB_SIZE   nSize,
                             HB_BOOL   fWrite )
{
   HB_SYMBOL_UNUSED( pCdxIndex );
   HB_SYMBOL_UNUSED( fWrite );   /* stream cipher is symmetric */

   if( ! s_fKeySet )
      return HB_TRUE;   /* no key set -> pass-through, bytes go to disk cleartext */

   crypt_stream( ulPage, pBuf, nSize );
   s_nCalls++;
   s_nBytes += nSize;
   return HB_TRUE;
}

/* --------- Harbour API ------------------------------------------------ */

/* SAMPLE20_SET_PASSWORD( cPass ) -> lOK
 * Derives the key.  Call before Install. */
HB_FUNC( SAMPLE20_SET_PASSWORD )
{
   const char * zPass = hb_parc( 1 );

   if( zPass == NULL )
   {
      hb_retl( HB_FALSE );
      return;
   }
   derive_key( zPass );
   hb_retl( HB_TRUE );
}

/* SAMPLE20_INSTALL_HOOKS() -> lOK */
HB_FUNC( SAMPLE20_INSTALL_HOOKS )
{
   if( ! s_fInstalled )
   {
      s_pPagePrev  = hb_cdxPageHookGet();
      s_fInstalled = HB_TRUE;
   }
   hb_cdxPageHookSet( xor_pageHook );
   hb_retl( HB_TRUE );
}

/* SAMPLE20_UNINSTALL_HOOKS() -> lOK */
HB_FUNC( SAMPLE20_UNINSTALL_HOOKS )
{
   hb_cdxPageHookSet( s_pPagePrev );
   s_pPagePrev  = NULL;
   s_fInstalled = HB_FALSE;
   hb_retl( HB_TRUE );
}

HB_FUNC( SAMPLE20_RESET_COUNTERS )
{
   s_nCalls = 0;
   s_nBytes = 0;
}

/* SAMPLE20_COUNTERS() -> { nCalls, nBytes } */
HB_FUNC( SAMPLE20_COUNTERS )
{
   PHB_ITEM pRet = hb_itemArrayNew( 2 );
   hb_arraySetNS( pRet, 1, s_nCalls );
   hb_arraySetNS( pRet, 2, s_nBytes );
   hb_itemReturnRelease( pRet );
}
