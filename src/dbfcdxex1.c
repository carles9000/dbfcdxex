/*
 * DBFCDXEX RDD - DBFCDX with pluggable encryption/decryption
 *
 * Copyright 2026 Carles Aubia <carles9000@gmail.com> 
 * Copyright 2026 Claude Code (IA) 
 *
 * Architecture:
 *   - Includes dbfcdx1.c with HB_CDXEX defined, activating CDX page hooks
 *   - Overrides structSize / newArea / open / create / close in the RDD table
 *   - DBF records are encrypted in putRec via HB_CDXEX_ENCRYPT (AES-CTR +
 *     per-file salt XOR on the nonce); nonce = recno-based, derived from
 *     file position
 *   - FPT memo *string* values are encrypted in putValue before delegating
 *     to the parent writer; non-string memos (array/date/numeric) are
 *     rejected with EG_UNSUPPORTED (Fase 4 defensive)
 *   - CDX index pages are encrypted via CDXEX_PAGE_ENCRYPT/DECRYPT macros
 *   - Key derivation: HMAC-SHA256(password, 10B random salt) via BCrypt
 *   - On-disk header (v1.1):
 *       salt (10 B) at 0x0C..0x15, encryption flag bit 0x02 at byte 0x16,
 *       format version at 0x17, encrypted canary (4 B) at 0x18..0x1B.
 *       Canary enables exact password verification (Fase 0 fix for A-5).
 *
 * Usage (Harbour):
 *   CDXEx_Setup( 'mypassword' )
 *   USE myfile VIA 'DBFCDXEX'
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2, or (at your option)
 * any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; see the file LICENSE.txt.  If not, write to
 * the Free Software Foundation, Inc., 51 Franklin Street, Fifth Floor,
 * Boston, MA 02110-1301 USA (or visit https://www.gnu.org/licenses/).
 *
 * As a special exception, the Harbour Project gives permission for
 * additional uses of the text contained in its release of Harbour.
 *
 * The exception is that, if you link the Harbour libraries with other
 * files to produce an executable, this does not by itself cause the
 * resulting executable to be covered by the GNU General Public License.
 * Your use of that executable is in no way restricted on account of
 * linking the Harbour library code into it.
 *
 * This exception does not however invalidate any other reasons why
 * the executable file might be covered by the GNU General Public License.
 *
 * This exception applies only to the code released by the Harbour
 * Project under the name Harbour.  If you copy code from other
 * Harbour Project or Free Software Foundation releases into a copy of
 * Harbour, as the General Public License permits, the exception does
 * not apply to the code that you add in this way.  To avoid misleading
 * anyone as to the status of such modified files, you must delete
 * this exception notice from them.
 *
 * If you write modifications of your own for Harbour, it is your choice
 * whether to permit this exception to apply to your modifications.
 * If you do not wish that, delete this exception notice.
 *
 */

/* ======================================================================
   PART 1 - Types and hook infrastructure (must precede dbfcdx1.c include)
   ====================================================================== */

#include "hbapi.h"
#define HB_CDX_DBGCODE   /* must precede hbrddcdx.h so CDXINDEX has RdLck/WrLck */
#include "hbrddcdx.h"   /* CDXAREA, CDXINDEX; transitively: hbrdddbf.h ->
                           hbapirdd.h -> dbinfo.ch (DB_CRYPT_SIX)          */
#include "hbapifs.h"    /* HB_FOFFSET, hb_fileReadAt/WriteAt/Flush, hb_fileDelete */
#include "hbapierr.h"   /* hb_errRT_BASE                                    */
#include "cdxex_audit.h"/* Sprint 2: RDD-level audit hooks                  */
#include "hbcdxhook.h"  /* #DBFCDXEX 2.2 paso 1 — HB_CDX_PAGE_HOOK type       */
#include "hbdbfhook.h"  /* #DBFCDXEX 2.2 paso 3 — DBF/FPT data hook API      */
#include "hbcdxsort.h"  /* #DBFCDXEX 2.2 paso 4 — CDX REINDEX sort-temp hook */
#include "hbdbfsession.h"/*#DBFCDXEX 2.2 paso 1 — HB_DBF_SESSION_HOOK type   */

/* #DBFCDXEX 2.2 paso 7 — forward declarations of the per-area default
 * hooks, so hb_cdxexOpen / hb_cdxexCreate can bind them into the area
 * snapshot.  Definitions live further down in this TU.                 */
static HB_BOOL hb_cdxexPageHook( void * pCdxIndex, HB_ULONG ulPage,
                                 HB_BYTE * pBuf, HB_SIZE nSize,
                                 HB_BOOL fWrite );
static HB_BOOL hb_cdxexDbfDataHook( void * pArea, HB_FOFFSET nonce,
                                    HB_UCHAR uKind, HB_BYTE * pBuf,
                                    HB_SIZE nSize, HB_BOOL fWrite );
static HB_BOOL hb_cdxexSortHook( void * pCdxArea, HB_BYTE * pBuf,
                                 HB_SIZE nSize, HB_FOFFSET nFilePos,
                                 HB_BOOL fWrite );

/* Minimal FPT definitions — mirror of hbrddfpt.h.  We do NOT include that
 * header because it redefines SUPERTABLE to (&fptSuper), which would break
 * the SUPER_* macro expansions that this TU inherits from hbrddcdx.h
 * (SUPERTABLE = &cdxSuper).  Only two bits are needed: the 8-byte memo
 * block header layout and the FPTIT_TEXT type tag.                        */
typedef struct _CDXEX_FPTBLOCK
{
   HB_BYTE  type[ 4 ];                 /* big-endian FPTIT_* type tag     */
   HB_BYTE  size[ 4 ];                 /* big-endian payload length       */
} CDXEX_FPTBLOCK;
#define CDXEX_FPTIT_TEXT    0x0001

/* Pluggable crypto engine interface.
 * fn_derive  : derives a 32-byte key from (password, salt)
 *              aSalt may be NULL (engines that ignore salt)
 *              returns HB_TRUE on success, HB_FALSE if the underlying
 *              primitive (e.g. BCrypt) is unavailable
 * fn_encrypt : encrypts buffer in-place; nOffset is the file position (for IV)
 * fn_decrypt : decrypts buffer in-place (same signature, symmetric ciphers
 *              may share the same function body)                            */
typedef struct _HB_CDXEX_ENGINE
{
   const char * szName;
   HB_BOOL ( * fn_derive  )( const char * szPassword,
                             const HB_BYTE * aSalt, HB_SIZE nSaltLen,
                             HB_BYTE * aKey );
   void ( * fn_encrypt )( const HB_BYTE * aKey, HB_BYTE * pBuf,
                          HB_SIZE nSize, HB_FOFFSET nOffset );
   void ( * fn_decrypt )( const HB_BYTE * aKey, HB_BYTE * pBuf,
                          HB_SIZE nSize, HB_FOFFSET nOffset );
} HB_CDXEX_ENGINE;

/* Extended work area: CDXAREA (which extends DBFAREA) + crypto state.
 * CDXAREA MUST be the first member so all existing CDXAREA/DBFAREA
 * pointer casts remain valid.                                              */
typedef struct _CDXEXAREA
{
   CDXAREA                   cdxarea;
   const HB_CDXEX_ENGINE *   pEngine;
   HB_BYTE                   aKey[ 32 ];
   HB_BYTE                   aSalt[ 10 ];     /* salt stored at bytes 0x0C..0x15*/
   HB_ULONGLONG              ullSaltNonce;    /* first 8B of salt as u64 (LE)   */
   char                      szPendPass[ 256 ];/* password retained until derive*/
   HB_BOOL                   fCryptoActive;   /* key loaded and ready           */
   HB_BOOL                   fOnDiskEncrypted;/* byte-0x16 bit 0x02 set on disk */
   HB_BYTE                   bFmtVer;         /* 0x01 (HMAC) or 0x02 (PBKDF2)   */
   HB_U16                    u16IterKib;      /* fmt 0x02: iter / 1024          */
   HB_BOOL                   fRecClear;       /* pRecord is decrypted in mem    */
   HB_BYTE *                 pDecBuf;         /* buffer ptr when fRecClear set  */
   HB_ULONG                  ulDecRec;        /* recno when fRecClear set       */
   /* Sprint 2 audit state (cdxex_audit.c).  Resolved at Open/Create,
    * cleared at Close.  See doc/auditoria/plan_auditoria.md.            */
   HB_BOOL                   fAudited;        /* any trigger matches           */
   HB_BOOL                   fAuditRead;      /* at least one lRead trigger    */
   HB_BOOL                   fAuditInFlight;  /* anti-recursion guard          */
   HB_BOOL                   fAuditSinkError; /* sticky sink failure           */
   /* #DBFCDXEX 2.2 paso 1 — per-area snapshot of the global hook registry.
    * Captured in Open/Create BEFORE SUPER_* so that any auto-opened
    * production .cdx reads its page 0 under a stable per-area context
    * ("timbre por puerta").  Not consumed in paso 1; call-sites still
    * read the global registry and remain as the compatibility fallback
    * during migration (plan step 7 retires the global path).            */
   HB_CDX_PAGE_HOOK          pCtxPageHook;    /* hb_cdxPageHookGet()    @OPEN  */
   HB_DBF_DATA_HOOK          pCtxDataHook;    /* hb_dbfDataHookGet()    @OPEN  */
   HB_CDX_SORT_HOOK          pCtxSortHook;    /* hb_cdxSortHookGet()    @OPEN  */
   HB_DBF_SESSION_HOOK       pCtxSessHook;    /* hb_dbfSessionHookGet() @OPEN  */
   /* #DBFCDXEX 2.2 paso 8 — NOCASE preservation across PACK + public create.
    * Read by the HB_CDXEX branch in src/dbfcdx1.c#hb_cdxOrderCreate to force
    * fNoCase for the tag being created.  Set by hb_cdxexRecreateIndexes for
    * every tag whose snapshot captured IgnoreCase=TRUE, and by the public
    * HB_FUNC CDXEX_ORDCREATENOCASE wrapper.  Always cleared after use.    */
   HB_BOOL                   fPackNoCaseHint;
} CDXEXAREA, * LPCDXEXAREA;

/* ADS-like on-disk header layout
 *   bytes 0x0C..0x15 (10 B) : random salt (fmt 0x01) OR
 *   bytes 0x0C..0x13  (8 B) : random salt + bytes 0x14..0x15 (2 B) iteration
 *                             counter in KiB units (fmt 0x02)
 *   byte  0x16     bit 0x02 : encryption marker (reserved byte that the
 *                             parent hb_dbfWriteDBHeader never regenerates)
 *   byte  0x17              : format version (0x01 or 0x02)
 *   bytes 0x18..0x1B (4 B)  : canary -- s_cdxexCanaryPlain encrypted with
 *                             the derived key under HB_CDXEX_CANARY_BASE
 *                             nonce.  Password check is EXACT regardless
 *                             of record count (empty tables included):
 *                             mismatch -> error 2009 "Invalid password".
 *
 * bVersion stays 0x03 (plain DBF) so parent dbf1.c does not auto-trigger SIX.
 *
 * Format version byte (0x17) semantics:
 *   0x01 (DBFCDXEX 1.0, default)
 *     - KDF: one-pass HMAC-SHA256(password, salt) -> 32-byte AES-256 key.
 *       Fast, weak against offline brute force; relies on password entropy.
 *     - Salt: 10 bytes at 0x0C..0x15.
 *   0x02 (DBFCDXEX 2.1, opt-in via CDXEx_Setup hOpts)
 *     - KDF: PBKDF2-HMAC-SHA256 with configurable iteration count.
 *     - Salt: 8 bytes at 0x0C..0x13 (64 bits of entropy, NIST-OK).
 *     - Iter: uint16 LE at 0x14..0x15, in units of 1024 (range
 *       ~1k..67M).  Rejected if 0.
 *
 *   Cipher is AES-256-CTR for both versions; only the KDF differs.
 *   Readers dispatch on the version byte.  Any other value is rejected at
 *   open via canary mismatch.                                              */
#define HB_CDXEX_VERSION        "2.2"

#define HB_CDXEX_HDR_SALT_OFS       0x0C
#define HB_CDXEX_HDR_SALT_LEN       10        /* fmt 0x01 salt span       */
#define HB_CDXEX_HDR_SALT_LEN_V2    8         /* fmt 0x02 salt span       */
#define HB_CDXEX_HDR_ITER_OFS       0x14      /* fmt 0x02 iter u16 LE     */
#define HB_CDXEX_HDR_MARK_OFS       0x16
#define HB_CDXEX_HDR_MARK_BIT       0x02
#define HB_CDXEX_HDR_FMT_OFS        0x17
#define HB_CDXEX_HDR_FMT_VER        0x01      /* legacy default           */
#define HB_CDXEX_HDR_FMT_VER_V2     0x02      /* PBKDF2 variant           */
#define HB_CDXEX_HDR_CANARY_OFS     0x18
#define HB_CDXEX_HDR_CANARY_LEN     4

/* PBKDF2 tuning constants (fmt 0x02) */
#define HB_CDXEX_PBKDF2_UNIT        1024      /* iter counter unit        */
#define HB_CDXEX_PBKDF2_ITER_DEF    100000    /* default when opt-in      */
#define HB_CDXEX_PBKDF2_ITER_MIN    1024      /* lower clamp              */
#define HB_CDXEX_PBKDF2_ITER_MAX    ( 65535U * HB_CDXEX_PBKDF2_UNIT )

#define HB_CDXEX_HDR_HAS_MARK( hdr ) \
   ( ( ( hdr )[ HB_CDXEX_HDR_MARK_OFS ] & HB_CDXEX_HDR_MARK_BIT ) != 0 )

/* Thin wrappers: mix the per-file salt_u64 into every nonce so same password
 * on two different files yields independent keystreams (ADS-like).         */
#define HB_CDXEX_NONCE( pEx, ofs ) \
   ( ( HB_FOFFSET ) ( ( HB_ULONGLONG ) ( ofs ) ^ ( pEx )->ullSaltNonce ) )
#define HB_CDXEX_ENCRYPT( pEx, buf, sz, ofs ) \
   ( pEx )->pEngine->fn_encrypt( ( pEx )->aKey, ( buf ), ( sz ), \
                                 HB_CDXEX_NONCE( pEx, ofs ) )
#define HB_CDXEX_DECRYPT( pEx, buf, sz, ofs ) \
   ( pEx )->pEngine->fn_decrypt( ( pEx )->aKey, ( buf ), ( sz ), \
                                 HB_CDXEX_NONCE( pEx, ofs ) )
/* Nonce base for REINDEX sort temp (full definition grouped with the other
 * _BASE constants in Part 4; declared here so that hb_cdxexSortCrypt can
 * reference it before the Part 4 block.                                     */
#define HB_CDXEX_SORT_BASE    ( ( HB_FOFFSET ) HB_LL( 0x400000000 ) )

/* Forward declarations */
static void hb_cdxexApplyEncrypt( LPCDXEXAREA pExArea, HB_BYTE * pBuf,
                                  HB_SIZE nSize, HB_ULONG ulPage );
static void hb_cdxexApplyDecrypt( LPCDXEXAREA pExArea, HB_BYTE * pBuf,
                                  HB_SIZE nSize, HB_ULONG ulPage );
static void hb_cdxexSortCrypt( LPCDXEXAREA pExArea, HB_BYTE * pBuf,
                               HB_SIZE nSize, HB_FOFFSET nFilePos );

/* Test-only sort-temp retention hook; the matching HB_FUNCs and the full
 * definitions live at the end of this TU (search CDXEX_SORTKEEPTMP).  The
 * `static` here keeps the symbols confined to this TU, and dbfcdx1.c
 * (included below) references them inside hb_cdxSortWritePage /
 * hb_cdxSortFree under #ifdef HB_CDXEX.                                   */
static HB_BOOL s_cdxexSortKeepTmp;
static char    s_cdxexSortLastTmp[ HB_PATH_MAX + 1 ];
static HB_BOOL hb_cdxexHdrMarker( LPCDXEXAREA pEx, HB_BOOL bSet );
static HB_ERRCODE hb_cdxexWriteDBHeader( AREAP pArea );
static void hb_cdxexDropIndexes( AREAP pArea );
static HB_BOOL hb_cdxexMemoCrypt( LPCDXEXAREA pEx, const HB_BYTE * pRecBuf,
                                   HB_ULONG ulRecNo, HB_BOOL fEncrypt );

/* Tag metadata snapshot captured before dropping indexes in PACK, so that
 * after records are re-encrypted with the new key, the same indexes can be
 * rebuilt in place via SELF_ORDCREATE -- pages written during the rebuild
 * flow through the DBFCDXEX hooks with fOnDiskEncrypted=TRUE, producing an
 * encrypted CDX on disk.  IgnoreCase is captured here (paso 8) and routed
 * back to hb_cdxOrderCreate through CDXEXAREA.fPackNoCaseHint, so NOCASE
 * tags survive PACK without a public NOCASE clause in SELF_ORDCREATE.      */
typedef struct _CDXEX_TAG_META
{
   char *                   szBag;        /* full path of .cdx bag  */
   char *                   szTag;        /* tag name               */
   char *                   szKey;        /* key expression as text */
   char *                   szFor;        /* FOR expression (may be NULL) */
   HB_BOOL                  fUnique;
   HB_BOOL                  fAscending;
   HB_BOOL                  fCustom;
   HB_BOOL                  fIgnoreCase;  /* #DBFCDXEX 2.2 paso 8      */
   struct _CDXEX_TAG_META * pNext;
} CDXEX_TAG_META, * LPCDXEX_TAG_META;

static LPCDXEX_TAG_META hb_cdxexSnapshotIndexes( AREAP pArea );
static HB_ERRCODE       hb_cdxexRecreateIndexes( AREAP pArea,
                                                 LPCDXEX_TAG_META pMeta );
static void             hb_cdxexFreeIndexSnapshot( LPCDXEX_TAG_META pMeta );

#define HB_CDXEX_PACK_LOCK_EXT  ".pack.lock"

/* #DBFCDXEX 2.2 paso 3 — thin wrappers that route DBF record / FPT memo
 * crypto through the public hb_dbfDataHook.  The default hook (installed
 * by hb_cdxexRddInit) delegates to HB_CDXEX_ENCRYPT/DECRYPT, so behaviour
 * is unchanged for our own areas; a USRRDD may install a different hook.
 * If no hook is installed (shouldn't happen for DBFCDXEX areas after
 * RddInit ran), the buffer is left untouched.
 * 2.2+ paso 3 (contexto por area): read the hook from the area snapshot
 * captured at OPEN (pCtxDataHook, paso 1), so each door carries the hook
 * that was global when it opened ("timbre por puerta").                  */
#define HB_CDXEX_HOOK_DBF_REC( pEx, buf, sz, ofs, fWr ) \
   do { \
      HB_DBF_DATA_HOOK __h = ( pEx )->pCtxDataHook; \
      if( __h != NULL ) \
         __h( ( pEx ), ( ofs ), HB_DBF_HOOK_REC, \
              ( buf ), ( sz ), ( fWr ) ); \
   } while( 0 )
#define HB_CDXEX_HOOK_DBF_MEMO( pEx, buf, sz, ofs, fWr ) \
   do { \
      HB_DBF_DATA_HOOK __h = ( pEx )->pCtxDataHook; \
      if( __h != NULL ) \
         __h( ( pEx ), ( ofs ), HB_DBF_HOOK_MEMO, \
              ( buf ), ( sz ), ( fWr ) ); \
   } while( 0 )

/* Macros expanded inside dbfcdx1.c when HB_CDXEX is defined.             */
#define CDXEX_PAGE_ENCRYPT( pIdx, pBuf, nSz, ulPg ) \
   hb_cdxexApplyEncrypt( ( LPCDXEXAREA ) ( pIdx )->pArea, \
                         ( pBuf ), ( nSz ), ( ulPg ) )
#define CDXEX_PAGE_DECRYPT( pIdx, pBuf, nSz, ulPg ) \
   hb_cdxexApplyDecrypt( ( LPCDXEXAREA ) ( pIdx )->pArea, \
                         ( pBuf ), ( nSz ), ( ulPg ) )
/* REINDEX sort temp (encrypt before write / decrypt after read).  Symmetric:
 * same macro on both paths, driven by absolute file position in the temp.   */
#define CDXEX_SORT_CRYPT( pCdxArea, pBuf, nSz, nFilePos ) \
   hb_cdxexSortCrypt( ( LPCDXEXAREA ) ( pCdxArea ), \
                      ( pBuf ), ( nSz ), ( nFilePos ) )

#define HB_CDXEX   /* activates hooks + name + suppresses registration     */

/* ======================================================================
   PART 2 - Base DBFCDX code (with HB_CDXEX hooks active)
   ====================================================================== */

#include "dbfcdx1.c"

/* ======================================================================
   PART 3 - Crypto engine: AES-256-CTR (BCrypt on Windows, OpenSSL on Linux; single-threaded)
   ====================================================================== */

#if defined( _WIN32 )

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#if defined( _MSC_VER )
#pragma comment( lib, "bcrypt.lib" )   /* MSVC auto-link; mingw uses {mingw64}-lbcrypt */
#endif

/* Per-process BCrypt providers, opened lazily on first use */
static BCRYPT_ALG_HANDLE s_hBcAes     = NULL;   /* AES / ECB        */
static BCRYPT_ALG_HANDLE s_hBcSha     = NULL;   /* SHA-256 plain    */
static BCRYPT_ALG_HANDLE s_hBcShaHmac = NULL;   /* SHA-256 HMAC flag*/
static BCRYPT_ALG_HANDLE s_hBcRng     = NULL;   /* CSPRNG           */

static void hb_bcryptEnsureAlg( void )
{
   if( s_hBcAes )
      return;
   if( BCryptOpenAlgorithmProvider( &s_hBcAes,
                                    BCRYPT_AES_ALGORITHM, NULL, 0 ) == 0 )
      BCryptSetProperty( s_hBcAes, BCRYPT_CHAINING_MODE,
                         ( PUCHAR ) BCRYPT_CHAIN_MODE_ECB,
                         sizeof( BCRYPT_CHAIN_MODE_ECB ), 0 );
   BCryptOpenAlgorithmProvider( &s_hBcSha,
                                BCRYPT_SHA256_ALGORITHM, NULL, 0 );
   BCryptOpenAlgorithmProvider( &s_hBcShaHmac,
                                BCRYPT_SHA256_ALGORITHM, NULL,
                                BCRYPT_ALG_HANDLE_HMAC_FLAG );
   BCryptOpenAlgorithmProvider( &s_hBcRng,
                                BCRYPT_RNG_ALGORITHM, NULL, 0 );
}

/* Fill pBuf with nSize cryptographically-random bytes via BCryptGenRandom.
 * Returns HB_TRUE on success. On failure, buffer content is unspecified.  */
static HB_BOOL hb_cdxexGenRandom( HB_BYTE * pBuf, HB_SIZE nSize )
{
   hb_bcryptEnsureAlg();
   if( s_hBcRng )
      return BCryptGenRandom( s_hBcRng, ( PUCHAR ) pBuf,
                              ( ULONG ) nSize, 0 ) == 0;
   return BCryptGenRandom( NULL, ( PUCHAR ) pBuf, ( ULONG ) nSize,
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG ) == 0;
}

/* Cached AES key to avoid re-importing the same 32-byte key on every page */
static HB_BYTE           s_aesLastKey[ 32 ] = { 0 };
static BCRYPT_KEY_HANDLE s_hBcKey           = NULL;
static PBYTE             s_pBcKeyObj        = NULL;

static HB_BOOL hb_cdxexEnsureKey( const HB_BYTE * aKey )
{
   DWORD cbKeyObj = 0, cbResult = 0;

   hb_bcryptEnsureAlg();
   if( ! s_hBcAes )
      return HB_FALSE;

   if( s_hBcKey && memcmp( s_aesLastKey, aKey, 32 ) == 0 )
      return HB_TRUE;   /* same key — reuse cached handle */

   if( s_hBcKey )  { BCryptDestroyKey( s_hBcKey ); s_hBcKey = NULL; }
   if( s_pBcKeyObj ) { hb_xfree( s_pBcKeyObj ); s_pBcKeyObj = NULL; }

   BCryptGetProperty( s_hBcAes, BCRYPT_OBJECT_LENGTH,
                      ( PBYTE ) &cbKeyObj, sizeof( cbKeyObj ),
                      &cbResult, 0 );
   s_pBcKeyObj = ( PBYTE ) hb_xgrab( cbKeyObj );

   if( BCryptGenerateSymmetricKey( s_hBcAes, &s_hBcKey,
                                   s_pBcKeyObj, cbKeyObj,
                                   ( PUCHAR ) aKey, 32, 0 ) == 0 )
      memcpy( s_aesLastKey, aKey, 32 );
   return s_hBcKey != NULL;
}

/* One ECB call generates the whole keystream over the counter buffer */
static void s_aesKeystream( const HB_BYTE * pCtr, HB_BYTE * pKs,
                            HB_SIZE nBytes )
{
   DWORD cbResult = 0;
   BCryptEncrypt( s_hBcKey, ( PUCHAR ) pCtr, ( ULONG ) nBytes, NULL, NULL, 0,
                  pKs, ( ULONG ) nBytes, &cbResult, 0 );
}

/* Key derivation: HMAC-SHA256(password, salt) -> 32-byte AES key.
 * ADS-like one-shot: no PBKDF2 iterations (a design decision — salt gives
 * per-file key uniqueness; iteration count is a separate attack-cost knob).
 *
 * Returns HB_FALSE if BCrypt is unavailable or fails.  Callers MUST treat
 * this as a hard error — never substitute a weaker fallback silently.      */
static HB_BOOL s_aesDerive( const char * szPassword,
                            const HB_BYTE * aSalt, HB_SIZE nSaltLen,
                            HB_BYTE * aKey )
{
   BCRYPT_HASH_HANDLE hHash = NULL;
   HB_BYTE            hashObj[ 512 ];   /* SHA-256 obj is ~60 bytes on Windows */

   hb_bcryptEnsureAlg();

   if( ! s_hBcShaHmac )
      return HB_FALSE;

   if( BCryptCreateHash( s_hBcShaHmac, &hHash, hashObj, sizeof( hashObj ),
                         ( PUCHAR ) szPassword,
                         ( ULONG ) strlen( szPassword ), 0 ) != 0 )
      return HB_FALSE;

   if( aSalt && nSaltLen > 0 )
      BCryptHashData( hHash, ( PUCHAR ) aSalt, ( ULONG ) nSaltLen, 0 );
   BCryptFinishHash( hHash, aKey, 32, 0 );
   BCryptDestroyHash( hHash );
   return HB_TRUE;
}

/* PBKDF2-HMAC-SHA256(password, salt, iter) -> 32-byte AES key (fmt 0x02).
 * Opt-in via CDXEx_Setup hOpts.  iter is the raw PBKDF2 iteration count
 * (not the KiB-encoded form).                                              */
static HB_BOOL s_aesDerivePBKDF2( const char * szPassword,
                                  const HB_BYTE * aSalt, HB_SIZE nSaltLen,
                                  HB_U32 u32Iter, HB_BYTE * aKey )
{
   hb_bcryptEnsureAlg();

   if( ! s_hBcShaHmac )
      return HB_FALSE;

   return BCryptDeriveKeyPBKDF2( s_hBcShaHmac,
                                 ( PUCHAR ) szPassword,
                                 ( ULONG ) strlen( szPassword ),
                                 ( PUCHAR ) aSalt, ( ULONG ) nSaltLen,
                                 ( ULONGLONG ) u32Iter,
                                 ( PUCHAR ) aKey, 32, 0 ) == 0;
}

#else  /* Linux: OpenSSL libcrypto (requires libssl-dev / -lcrypto) */

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

/* Fill pBuf with nSize cryptographically-random bytes via RAND_bytes.
 * Returns HB_TRUE on success. On failure, buffer content is unspecified.  */
static HB_BOOL hb_cdxexGenRandom( HB_BYTE * pBuf, HB_SIZE nSize )
{
   return RAND_bytes( pBuf, ( int ) nSize ) == 1;
}

/* Cached AES context to avoid re-importing the same 32-byte key per page */
static HB_BYTE          s_aesLastKey[ 32 ] = { 0 };
static EVP_CIPHER_CTX * s_pAesCtx           = NULL;

static HB_BOOL hb_cdxexEnsureKey( const HB_BYTE * aKey )
{
   if( s_pAesCtx && memcmp( s_aesLastKey, aKey, 32 ) == 0 )
      return HB_TRUE;   /* same key — reuse cached context */

   if( ! s_pAesCtx )
      s_pAesCtx = EVP_CIPHER_CTX_new();
   if( ! s_pAesCtx )
      return HB_FALSE;

   EVP_EncryptInit_ex( s_pAesCtx, EVP_aes_256_ecb(), NULL, aKey, NULL );
   EVP_CIPHER_CTX_set_padding( s_pAesCtx, 0 );
   memcpy( s_aesLastKey, aKey, 32 );
   return HB_TRUE;
}

/* One ECB shot generates the whole keystream over the counter buffer */
static void s_aesKeystream( const HB_BYTE * pCtr, HB_BYTE * pKs,
                            HB_SIZE nBytes )
{
   int nOut = 0, nFin = 0;

   EVP_EncryptInit_ex( s_pAesCtx, NULL, NULL, NULL, NULL );  /* reset, keep key */
   EVP_EncryptUpdate( s_pAesCtx, pKs, &nOut, pCtr, ( int ) nBytes );
   EVP_EncryptFinal_ex( s_pAesCtx, pKs + nOut, &nFin );
}

/* Key derivation: HMAC-SHA256(password, salt) -> 32-byte AES key.
 * Identical construction to the Windows branch (same one-shot ADS-like
 * design); OpenSSL HMAC() is byte-equivalent to the BCrypt HMAC above.
 * Returns HB_FALSE on failure — callers treat this as a hard error.       */
static HB_BOOL s_aesDerive( const char * szPassword,
                            const HB_BYTE * aSalt, HB_SIZE nSaltLen,
                            HB_BYTE * aKey )
{
   unsigned int nOut = 0;

   if( ! HMAC( EVP_sha256(),
               szPassword, ( int ) strlen( szPassword ),
               aSalt, nSaltLen, aKey, &nOut ) )
      return HB_FALSE;
   return nOut == 32;
}

/* PBKDF2-HMAC-SHA256(password, salt, iter) -> 32-byte AES key (fmt 0x02). */
static HB_BOOL s_aesDerivePBKDF2( const char * szPassword,
                                  const HB_BYTE * aSalt, HB_SIZE nSaltLen,
                                  HB_U32 u32Iter, HB_BYTE * aKey )
{
   return PKCS5_PBKDF2_HMAC( szPassword, ( int ) strlen( szPassword ),
                             aSalt, ( int ) nSaltLen,
                             ( int ) u32Iter, EVP_sha256(),
                             32, aKey ) == 1;
}

#endif

/*
 * AES-256-CTR encrypt/decrypt (symmetric: same function for both).
 * Counter layout (128 bits, big-endian):
 *   [  0.. 7]  block index within the page  (64-bit)
 *   [ 8..15]  page offset / nonce           (64-bit)
 * This guarantees a unique counter for every 16-byte block in the file.
 *
 * Bulk strategy: build all counters in one contiguous buffer and emit the
 * keystream with a SINGLE call (ECB mode).  Reduces crypto calls from
 * one-per-16-bytes down to one-per-call.  Stack buffer covers the common
 * cases (DBF record up to ~4 KB, CDX page 512 B, FPT block 512 B);
 * larger inputs fall back to the heap.
 */
#define S_AES_CTR_STACK_BLOCKS  256                  /* 4 KB */
#define S_AES_CTR_STACK_BYTES   ( S_AES_CTR_STACK_BLOCKS * 16 )

static void s_aesCtr( const HB_BYTE * aKey, HB_BYTE * pBuf,
                      HB_SIZE nSize, HB_FOFFSET nOffset )
{
   HB_BYTE        ctrStack[ S_AES_CTR_STACK_BYTES ];
   HB_BYTE        ksStack[  S_AES_CTR_STACK_BYTES ];
   HB_BYTE *      pCtr    = ctrStack;
   HB_BYTE *      pKs     = ksStack;
   HB_ULONGLONG   ulOfs   = ( HB_ULONGLONG ) ( HB_LONGLONG ) nOffset;
   HB_SIZE        nBlocks = ( nSize + 15 ) / 16;
   HB_SIZE        nCtrBytes = nBlocks * 16;
   HB_BOOL        fHeap   = HB_FALSE;
   HB_SIZE        i;
   HB_ULONGLONG   nBlock;

   if( nSize == 0 )
      return;

   if( ! hb_cdxexEnsureKey( aKey ) )
      return;   /* crypto backend unavailable — data unchanged (should never happen) */

   if( nCtrBytes > S_AES_CTR_STACK_BYTES )
   {
      pCtr = ( HB_BYTE * ) hb_xgrab( nCtrBytes );
      pKs  = ( HB_BYTE * ) hb_xgrab( nCtrBytes );
      fHeap = HB_TRUE;
   }

   /* Fill counter buffer: each 16-byte slot = [ block_idx(8) || nonce(8) ] big-endian */
   for( nBlock = 0; nBlock < nBlocks; nBlock++ )
   {
      HB_BYTE * c = pCtr + nBlock * 16;
      c[  0 ] = ( HB_BYTE ) ( nBlock >> 56 );
      c[  1 ] = ( HB_BYTE ) ( nBlock >> 48 );
      c[  2 ] = ( HB_BYTE ) ( nBlock >> 40 );
      c[  3 ] = ( HB_BYTE ) ( nBlock >> 32 );
      c[  4 ] = ( HB_BYTE ) ( nBlock >> 24 );
      c[  5 ] = ( HB_BYTE ) ( nBlock >> 16 );
      c[  6 ] = ( HB_BYTE ) ( nBlock >>  8 );
      c[  7 ] = ( HB_BYTE ) ( nBlock        );
      c[  8 ] = ( HB_BYTE ) ( ulOfs  >> 56 );
      c[  9 ] = ( HB_BYTE ) ( ulOfs  >> 48 );
      c[ 10 ] = ( HB_BYTE ) ( ulOfs  >> 40 );
      c[ 11 ] = ( HB_BYTE ) ( ulOfs  >> 32 );
      c[ 12 ] = ( HB_BYTE ) ( ulOfs  >> 24 );
      c[ 13 ] = ( HB_BYTE ) ( ulOfs  >> 16 );
      c[ 14 ] = ( HB_BYTE ) ( ulOfs  >>  8 );
      c[ 15 ] = ( HB_BYTE ) ( ulOfs        );
   }

   /* One shot generates the whole keystream */
   s_aesKeystream( pCtr, pKs, nCtrBytes );

   /* XOR keystream into the input buffer (truncate to exact nSize) */
   for( i = 0; i < nSize; i++ )
      pBuf[ i ] ^= pKs[ i ];

   if( fHeap )
   {
      hb_xfree( pCtr );
      hb_xfree( pKs );
   }
}

/*
 * Position-indexed AES-CTR, used by the REINDEX sort temp hooks.
 *
 * Unlike s_aesCtr (one logical message with nonce = nOffset, counter 0..N-1),
 * this variant treats the whole temp file as a single keystream indexed by
 * absolute byte position:
 *      block_index        = nFilePos / 16        (high  64-bit of counter)
 *      byte_within_block  = nFilePos % 16        (skipped prefix)
 *      nonce_u64          = nNonce               (low   64-bit of counter)
 *
 * This lets a reader decrypt an arbitrary byte slice [nFilePos, nFilePos+nSize)
 * even when it does not line up with the original hb_fileWriteAt chunk; sort
 * read chunking differs from write chunking after hb_cdxSortOut recomputes
 * ulPgKeys.
 */
static void s_aesCtrAtPos( const HB_BYTE * aKey, HB_BYTE * pBuf,
                           HB_SIZE nSize, HB_FOFFSET nNonce,
                           HB_FOFFSET nFilePos )
{
   HB_BYTE        ctrStack[ S_AES_CTR_STACK_BYTES ];
   HB_BYTE        ksStack[  S_AES_CTR_STACK_BYTES ];
   HB_BYTE *      pCtr    = ctrStack;
   HB_BYTE *      pKs     = ksStack;
   HB_ULONGLONG   ulPos   = ( HB_ULONGLONG ) ( HB_LONGLONG ) nFilePos;
   HB_ULONGLONG   ulNonce = ( HB_ULONGLONG ) ( HB_LONGLONG ) nNonce;
   HB_ULONGLONG   ulStart = ulPos >> 4;                /* block index       */
   HB_SIZE        nPre    = ( HB_SIZE ) ( ulPos & 0xF );/* prefix byte count */
   HB_SIZE        nTotal  = nPre + nSize;
   HB_SIZE        nBlocks = ( nTotal + 15 ) / 16;
   HB_SIZE        nCtrBytes = nBlocks * 16;
   HB_BOOL        fHeap   = HB_FALSE;
   HB_SIZE        i;
   HB_ULONGLONG   nBlock;

   if( nSize == 0 )
      return;

   if( ! hb_cdxexEnsureKey( aKey ) )
      return;

   if( nCtrBytes > S_AES_CTR_STACK_BYTES )
   {
      pCtr = ( HB_BYTE * ) hb_xgrab( nCtrBytes );
      pKs  = ( HB_BYTE * ) hb_xgrab( nCtrBytes );
      fHeap = HB_TRUE;
   }

   for( nBlock = 0; nBlock < nBlocks; nBlock++ )
   {
      HB_BYTE *    c = pCtr + nBlock * 16;
      HB_ULONGLONG n = ulStart + nBlock;
      c[  0 ] = ( HB_BYTE ) ( n       >> 56 );
      c[  1 ] = ( HB_BYTE ) ( n       >> 48 );
      c[  2 ] = ( HB_BYTE ) ( n       >> 40 );
      c[  3 ] = ( HB_BYTE ) ( n       >> 32 );
      c[  4 ] = ( HB_BYTE ) ( n       >> 24 );
      c[  5 ] = ( HB_BYTE ) ( n       >> 16 );
      c[  6 ] = ( HB_BYTE ) ( n       >>  8 );
      c[  7 ] = ( HB_BYTE ) ( n            );
      c[  8 ] = ( HB_BYTE ) ( ulNonce >> 56 );
      c[  9 ] = ( HB_BYTE ) ( ulNonce >> 48 );
      c[ 10 ] = ( HB_BYTE ) ( ulNonce >> 40 );
      c[ 11 ] = ( HB_BYTE ) ( ulNonce >> 32 );
      c[ 12 ] = ( HB_BYTE ) ( ulNonce >> 24 );
      c[ 13 ] = ( HB_BYTE ) ( ulNonce >> 16 );
      c[ 14 ] = ( HB_BYTE ) ( ulNonce >>  8 );
      c[ 15 ] = ( HB_BYTE ) ( ulNonce       );
   }

   s_aesKeystream( pCtr, pKs, nCtrBytes );

   /* Skip the first nPre keystream bytes (pre-block padding) and XOR the
    * next nSize bytes against the caller's buffer.                        */
   for( i = 0; i < nSize; i++ )
      pBuf[ i ] ^= pKs[ nPre + i ];

   if( fHeap )
   {
      hb_xfree( pCtr );
      hb_xfree( pKs );
   }
}

static const HB_CDXEX_ENGINE s_engineAes =
{
   "aes256",
   s_aesDerive,
   s_aesCtr,   /* encrypt */
   s_aesCtr    /* decrypt (CTR is its own inverse) */
};

/* Engine registry - NULL-terminated, extend here for future engines      */
static const HB_CDXEX_ENGINE * const s_engines[] =
{
   &s_engineAes,
   NULL
};

static const HB_CDXEX_ENGINE * hb_cdxexFindEngine( const char * szName )
{
   int i;

   for( i = 0; s_engines[ i ]; i++ )
   {
      if( hb_stricmp( s_engines[ i ]->szName, szName ) == 0 )
         return s_engines[ i ];
   }
   return NULL;
}

/* ======================================================================
   PART 4 - CDX page hook implementations (called from macros in Part 1)
   ====================================================================== */

static void hb_cdxexApplyEncrypt( LPCDXEXAREA pExArea, HB_BYTE * pBuf,
                                  HB_SIZE nSize, HB_ULONG ulPage )
{
   if( pExArea->fCryptoActive && pExArea->fOnDiskEncrypted && pExArea->pEngine )
      HB_CDXEX_ENCRYPT( pExArea, pBuf, nSize, ( HB_FOFFSET ) ulPage );
}

static void hb_cdxexApplyDecrypt( LPCDXEXAREA pExArea, HB_BYTE * pBuf,
                                  HB_SIZE nSize, HB_ULONG ulPage )
{
   if( pExArea->fCryptoActive && pExArea->fOnDiskEncrypted && pExArea->pEngine )
      HB_CDXEX_DECRYPT( pExArea, pBuf, nSize, ( HB_FOFFSET ) ulPage );
}

/* REINDEX sort temp cipher (symmetric: same call for encrypt and decrypt).
 * Called from hb_cdxSortWritePage / hb_cdxSortGetPageKey under HB_CDXEX via
 * the CDXEX_SORT_CRYPT macro.  Nonce is a single area-scoped constant and
 * the AES-CTR counter is driven by the absolute file offset, so any byte
 * slice [nFilePos, nFilePos+nSize) decrypts correctly regardless of how the
 * sort re-chunks reads after hb_cdxSortOut.                                */
static void hb_cdxexSortCrypt( LPCDXEXAREA pExArea, HB_BYTE * pBuf,
                               HB_SIZE nSize, HB_FOFFSET nFilePos )
{
   if( pExArea && pExArea->fCryptoActive &&
       pExArea->fOnDiskEncrypted && pExArea->pEngine )
   {
      s_aesCtrAtPos( pExArea->aKey, pBuf, nSize,
                     HB_CDXEX_NONCE( pExArea, HB_CDXEX_SORT_BASE ),
                     nFilePos );
   }
}

/* ======================================================================
   PART 4b - DBF record and FPT memo encryption
   ======================================================================
   Invariant: pRecord in DBFAREA always holds ENCRYPTED bytes (same as
   on disk).  getValue decrypts → SUPER → re-encrypts.  putValue does
   the same in reverse.  append encrypts the blank buffer so the
   invariant holds from the moment a new record is created.

   Nonce spaces (prevent (key,nonce) reuse across file types):
     CDX pages : ulPage           (small, < file_size/page_size)
     DBF recs  : 0x0001_0000_0000 + ulRecNo
     FPT memos : 0x0002_0000_0000 + (ulRecNo << 16) + uiField
     Canary    : 0x0003_0000_0000 (one, header-only)
   ==================================================================== */

#define HB_CDXEX_DBF_BASE     ( ( HB_FOFFSET ) HB_LL( 0x100000000 ) )
#define HB_CDXEX_MEMO_BASE    ( ( HB_FOFFSET ) HB_LL( 0x200000000 ) )
#define HB_CDXEX_CANARY_BASE  ( ( HB_FOFFSET ) HB_LL( 0x300000000 ) )
/* HB_CDXEX_SORT_BASE is defined earlier (near HB_CDXEX_NONCE) so that
 * hb_cdxexSortCrypt can reference it.                                       */

/* Plaintext canary bytes.  Stored encrypted at header offset 0x18 (4 B).
 * Open-time probe: decrypt the on-disk canary with the derived key; if it
 * matches these bytes, the password is correct.  Random-match probability
 * is 1/2^32 (~2.3e-10), effectively zero in practice, regardless of
 * record count -- fixes A-5 (probabilistic probe) and works for empty
 * tables too.                                                            */
static const HB_BYTE s_cdxexCanaryPlain[ HB_CDXEX_HDR_CANARY_LEN ] =
   { 0xC9, 0xDA, 0xEE, 0x01 };

/* Forward: super table filled by hb_rddInheritEx at RDD registration time. */
static RDDFUNCS   cdxexSuper;
static HB_USHORT  s_cdxexRddId = 0;

/* Fase 3: lazy-decrypt helper.
 *
 * Invariant (Fase 3): pRecord may hold CLEAR bytes (fRecClear == TRUE) or
 * ENCRYPTED bytes (fRecClear == FALSE).  After SUPER reloads from disk via
 * the lazy-read path, pRecord holds encrypted bytes => fRecClear must be
 * FALSE.  getValue/putValue call this helper so the record is decrypted
 * AT MOST ONCE per (record cache lifetime).  putRec re-encrypts before
 * flushing to disk.
 */
static void hb_cdxexEnsureDecrypted( LPCDXEXAREA pEx )
{
   AREAP    pArea = ( AREAP ) pEx;
   DBFAREAP pDbf  = &pEx->cdxarea.dbfarea;

   if( ! pEx->fCryptoActive || ! pEx->fOnDiskEncrypted || ! pEx->pEngine )
      return;

   /* Force lazy disk read if the record buffer is stale (e.g. post-GOTO).
    * We read directly rather than calling SUPER_DELETED/SELF_GETREC because
    * the inherited DBF getRec path treats bytes 'D'/'E' at offset 0 as the
    * DBF/SIX "encrypted" flag and rewrites pRecord[0] — our ciphertext may
    * happen to start with those bytes, which corrupts the record. */
   if( ! pDbf->fValidBuffer && pDbf->fPositioned && pDbf->pRecord )
   {
      if( pDbf->ulRecNo == 0 || pDbf->ulRecNo > pDbf->ulRecCount )
      {
         pArea->fEof = pDbf->fValidBuffer = HB_TRUE;
         return;
      }
      if( hb_fileReadAt( pDbf->pDataFile, pDbf->pRecord, pDbf->uiRecordLen,
                         ( HB_FOFFSET ) pDbf->uiHeaderLen +
                         ( HB_FOFFSET ) ( pDbf->ulRecNo - 1 ) *
                         ( HB_FOFFSET ) pDbf->uiRecordLen )
          != ( HB_SIZE ) pDbf->uiRecordLen )
         return;
      pDbf->fValidBuffer = HB_TRUE;
      pEx->fRecClear = HB_FALSE;
   }

   if( pArea->fEof || pDbf->ulRecNo == 0 )
      return;

   /* CDX hb_cdxTagDoIndex (fDirectRead path) swaps pDbf->pRecord to point
    * at its own sort buffer which holds ENCRYPTED bytes read raw from disk.
    * fRecClear tied to the normal record buffer is stale for that case —
    * detect the swap by comparing buffer pointer + record number. */
   if( pEx->fRecClear &&
       ( pEx->pDecBuf != pDbf->pRecord || pEx->ulDecRec != pDbf->ulRecNo ) )
      pEx->fRecClear = HB_FALSE;

   if( ! pEx->fRecClear )
   {
      HB_CDXEX_HOOK_DBF_REC( pEx, pDbf->pRecord, pDbf->uiRecordLen,
                             HB_CDXEX_DBF_BASE + ( HB_FOFFSET ) pDbf->ulRecNo,
                             HB_FALSE );
      pEx->fRecClear = HB_TRUE;
      pEx->pDecBuf   = pDbf->pRecord;
      pEx->ulDecRec  = pDbf->ulRecNo;
      /* refresh fDeleted now that pRecord[0] is in clear text */
      pDbf->fDeleted = pDbf->pRecord[ 0 ] == '*';
   }
}

/* ======================================================================
   PART 5 - Password resolution

   Two layers:
     - s_szGeneralPass: application-wide password set by CDXEx_Setup(cPass).
       Sticky: survives across USE/CREATE calls until explicitly cleared.
     - s_szPendingPass: one-shot override armed by DbfcdxexSetPendingPass(),
       invoked by the "USE ... PASSWORD <pw>" #command for per-table keys.
       Consumed (cleared) by the first subsequent open/create.

   Resolution at open/create: pending beats general.  Engine is always
   "aes256" since v1.0 (dummy/rot13 removed).
   ====================================================================== */

static char   s_szGeneralPass[ 256 ] = "";
static char   s_szPendingPass[ 256 ] = "";

/* Global KDF opt-in state (fmt 0x02).  Default is fmt 0x01 (HMAC one-shot).
 * Set via CDXEx_Setup( cPass, { "kdf" => "PBKDF2", "iterations" => N } ).
 * Inherited by both General and Pending password paths at activation time.
 * Resetting the general password (CDXEx_Setup() with no args) also
 * reverts to fmt 0x01.                                                     */
static HB_BYTE s_bGeneralFmt       = HB_CDXEX_HDR_FMT_VER;
static HB_U16  s_u16GeneralIterKib = 0;

/* ======================================================================
   PART 6 - DBFCDXEX RDD overrides
   ====================================================================== */

/* Redefine SUPERTABLE so SUPER_xxx macros in our functions use cdxexSuper */
#undef  SUPERTABLE
#define SUPERTABLE  ( &cdxexSuper )

/* --- Sprint 2 audit helpers ------------------------------------------
 * Centralize the call into cdxex_audit_emit_c and enforce:
 *   - early-out when the work area has no matching trigger
 *   - anti-recursion (audit blocks reading from the same table would
 *     otherwise loop; the DBF/FILE sinks in Sprint 3 will also benefit)
 *   - sticky sink error (after one failed emit, every subsequent write
 *     refuses with HB_FAILURE so the caller sees the problem)
 * The event carries the real path (pDbf->szDataFileName) plus recno.   */
static HB_BOOL hb_cdxexAuditBlockedByError( LPCDXEXAREA pEx )
{
   return pEx->fAudited && pEx->fAuditSinkError;
}

static HB_ERRCODE hb_cdxexAuditEmit( LPCDXEXAREA pEx, CDXEX_CMD cmd,
                                     const char * szField,
                                     PHB_ITEM pOld, PHB_ITEM pNew,
                                     PHB_ITEM pExtras )
{
   DBFAREAP     pDbf;
   PHB_ITEM     pExt;
   HB_ERRCODE   rc;
   const char * szPath;

   if( ! pEx->fAudited || pEx->fAuditInFlight || pEx->fAuditSinkError )
      return HB_SUCCESS;

   pDbf   = &pEx->cdxarea.dbfarea;
   szPath = pDbf->szDataFileName ? pDbf->szDataFileName : "";
   pExt   = pExtras ? pExtras : hb_hashNew( NULL );

   {
      PHB_ITEM pRec = hb_itemPutNL( NULL, pDbf->ulRecNo );
      PHB_ITEM pKey = hb_itemPutC( NULL, "recno" );
      hb_hashAdd( pExt, pKey, pRec );
      hb_itemRelease( pKey );
      hb_itemRelease( pRec );
   }

   /* Sprint 8 Fase A.3: carry alias + work-area number so triggers and
    * sinks can key off something user-friendly.                         */
   if( pEx->cdxarea.dbfarea.area.atomAlias )
   {
      const char * szAlias = hb_dynsymName( ( PHB_DYNS ) pEx->cdxarea.dbfarea.area.atomAlias );
      if( szAlias && *szAlias )
      {
         PHB_ITEM pVal = hb_itemPutC( NULL, szAlias );
         PHB_ITEM pKey = hb_itemPutC( NULL, "alias" );
         hb_hashAdd( pExt, pKey, pVal );
         hb_itemRelease( pKey );
         hb_itemRelease( pVal );
      }
   }
   {
      PHB_ITEM pArea = hb_itemPutNI( NULL, ( int ) pEx->cdxarea.dbfarea.area.uiArea );
      PHB_ITEM pKey  = hb_itemPutC( NULL, "area" );
      hb_hashAdd( pExt, pKey, pArea );
      hb_itemRelease( pKey );
      hb_itemRelease( pArea );
   }

   pEx->fAuditInFlight = HB_TRUE;
   rc = cdxex_audit_emit_c( szPath, cmd, szField, pOld, pNew, pExt,
                            pEx->pCtxSessHook );
   pEx->fAuditInFlight = HB_FALSE;

   if( ! pExtras )
      hb_itemRelease( pExt );

   if( rc != HB_SUCCESS )
      pEx->fAuditSinkError = HB_TRUE;
   return rc;
}

/* Variant used by OPEN_DENIED (no szDataFileName / no work area yet).  */
static HB_ERRCODE hb_cdxexAuditEmitPath( const char * szPath, CDXEX_CMD cmd,
                                         PHB_ITEM pExtras )
{
   HB_BOOL fAud = HB_FALSE;

   cdxex_audit_resolve_for( szPath, &fAud, NULL );
   if( ! fAud )
      return HB_SUCCESS;
   /* OPEN_DENIED runs before the work area is attached: no per-area
    * session hook available, pass NULL (event will carry no user).      */
   return cdxex_audit_emit_c( szPath, cmd, NULL, NULL, NULL, pExtras, NULL );
}

/* Emit OPEN_DENIED carrying the originating error code as 'cargo'.
 * Sprint 8 Fase A.3: 'cargo' is the generic per-event payload slot
 * recognised by the DBF/FILE sinks; 'err_code' used to live outside
 * that contract so nothing persisted it.                                 */
static void hb_cdxexAuditOpenDenied( LPDBOPENINFO pOpenInfo, int iErr )
{
   const char * szPath;
   PHB_ITEM     pExtras;
   PHB_ITEM     pK, pV;

   if( ! pOpenInfo || ! pOpenInfo->abName )
      return;
   szPath = pOpenInfo->abName;

   pExtras = hb_hashNew( NULL );
   pK = hb_itemPutC( NULL, "cargo" );
   pV = hb_itemPutNI( NULL, iErr );
   hb_hashAdd( pExtras, pK, pV );
   hb_itemRelease( pK );
   hb_itemRelease( pV );

   hb_cdxexAuditEmitPath( szPath, CDXEX_CMD_OPEN_DENIED, pExtras );
   hb_itemRelease( pExtras );
}

/* append: SUPER creates a blank record (spaces) and may flush it to disk
 * in shared mode BEFORE our hook runs.  Two state-machine problems:
 *
 *  (1) TBrowse bug: if getValue left fRecClear=TRUE (stale lazy-decrypt
 *      cache for the OLD record), SUPER_APPEND's internal goCold on the
 *      NEW blank record calls putRec with fRecClear=TRUE => encrypts the
 *      blank, then our hook encrypts again => double-encrypt with same
 *      nonce => stream cipher cancels => 0x20 in clear on disk.
 *
 *  (2) Pending-FIELDPUT bug (regression of the naive fix): if the current
 *      record has uncommitted FIELDPUT data (fRecClear=TRUE from putValue,
 *      fRecordChanged=TRUE), blindly resetting fRecClear=FALSE before
 *      SUPER_APPEND makes putRec skip encryption on the flush of the
 *      PREVIOUS record => previous record written in clear.
 *
 * Fix: flush any pending changes to the CURRENT record first (so they get
 * encrypted with the correct nonce), THEN reset fRecClear so the goCold on
 * the NEW blank record inside SUPER_APPEND does not encrypt prematurely;
 * our hook encrypts the new record once after SUPER_APPEND completes. */
static HB_ERRCODE hb_cdxexAppend( AREAP pArea, HB_BOOL bUnLockAll )
{
   LPCDXEXAREA pEx     = ( LPCDXEXAREA ) pArea;
   DBFAREAP    pDbf    = &pEx->cdxarea.dbfarea;
   HB_ERRCODE  errCode;

   if( hb_cdxexAuditBlockedByError( pEx ) )
   {
      hb_errRT_BASE( EG_WRITE, 2030,
         "DBFCDXEX audit sink has previously failed on this work area; "
         "write refused until the table is closed and reopened",
         "DBFCDXEX_APPEND", 0 );
      return HB_FAILURE;
   }

   if( pEx->fCryptoActive && pEx->fOnDiskEncrypted )
   {
      if( pDbf->fRecordChanged )
      {
         errCode = SELF_GOCOLD( pArea );
         if( errCode != HB_SUCCESS )
            return errCode;
      }
      pEx->fRecClear = HB_FALSE;
      pEx->pDecBuf   = NULL;
      pEx->ulDecRec  = 0;
   }

   errCode = SUPER_APPEND( pArea, bUnLockAll );

   if( errCode == HB_SUCCESS && pEx->fCryptoActive && pEx->fOnDiskEncrypted &&
       pEx->pEngine && ! pArea->fEof && pDbf->ulRecNo != 0 )
   {
      HB_CDXEX_HOOK_DBF_REC( pEx, pDbf->pRecord, pDbf->uiRecordLen,
                             HB_CDXEX_DBF_BASE + ( HB_FOFFSET ) pDbf->ulRecNo,
                             HB_TRUE );
      pEx->fRecClear = HB_FALSE;   /* pRecord now holds ciphertext */

      if( pDbf->fShared && pDbf->pDataFile )
      {
         /* SUPER_APPEND's internal GOCOLD wrote CLEAR blank to disk before
          * our state was coherent; overwrite with ciphertext. */
         hb_fileWriteAt( pDbf->pDataFile, pDbf->pRecord,
                         ( HB_SIZE ) pDbf->uiRecordLen,
                         ( HB_FOFFSET ) pDbf->uiHeaderLen +
                         ( HB_FOFFSET ) ( pDbf->ulRecNo - 1 ) *
                         ( HB_FOFFSET ) pDbf->uiRecordLen );
      }
   }

   if( errCode == HB_SUCCESS && pEx->fAudited )
   {
      if( hb_cdxexAuditEmit( pEx, CDXEX_CMD_APPEND, NULL, NULL, NULL, NULL ) !=
          HB_SUCCESS )
         errCode = HB_FAILURE;
   }

   return errCode;
}

/* getValue (Fase 3): decrypt-once-then-cached.  Decrypts pRecord in place
 * (if not already clear) and delegates to SUPER_GETVALUE.  No re-encrypt
 * on exit: pRecord stays clear until putRec flushes it or the buffer is
 * invalidated by a position change. */
static HB_ERRCODE hb_cdxexGetValue( AREAP pArea, HB_USHORT uiIndex,
                                    PHB_ITEM pItem )
{
   LPCDXEXAREA pEx  = ( LPCDXEXAREA ) pArea;
   DBFAREAP    pDbf = &pEx->cdxarea.dbfarea;
   HB_ERRCODE  errCode;
   HB_BOOL     bMemo;
   HB_BOOL     fEnc;

   fEnc = pEx->fCryptoActive && pEx->fOnDiskEncrypted && ! pArea->fEof &&
          pDbf->ulRecNo != 0;

   if( ! fEnc )
      errCode = SUPER_GETVALUE( pArea, uiIndex, pItem );
   else
   {
      bMemo = ( uiIndex >= 1 && uiIndex <= pArea->uiFieldCount &&
                ( pArea->lpFields[ uiIndex - 1 ].uiType == HB_FT_MEMO ||
                  pArea->lpFields[ uiIndex - 1 ].uiType == HB_FT_ANY ) );

      hb_cdxexEnsureDecrypted( pEx );
      errCode = SUPER_GETVALUE( pArea, uiIndex, pItem );

      if( errCode == HB_SUCCESS && bMemo && HB_IS_STRING( pItem ) )
      {
         HB_SIZE    nLen   = hb_itemGetCLen( pItem );
         HB_BYTE *  pBuf   = ( HB_BYTE * ) hb_xgrab( nLen + 1 );
         HB_FOFFSET nNonce = HB_CDXEX_MEMO_BASE +
                             ( HB_FOFFSET ) ( ( HB_ULONGLONG ) pDbf->ulRecNo << 16 ) +
                             ( HB_FOFFSET ) uiIndex;

         memcpy( pBuf, hb_itemGetCPtr( pItem ), nLen );
         pBuf[ nLen ] = 0;
         HB_CDXEX_HOOK_DBF_MEMO( pEx, pBuf, nLen, nNonce, HB_FALSE );
         hb_itemPutCL( pItem, ( const char * ) pBuf, nLen );
         hb_xfree( pBuf );
      }
   }

   /* Sprint 2: GETVALUE audit only when at least one trigger has
    * lRead==.T. (fast-path early-out otherwise).
    * Sprint 8 Fase C.2: strict policy -- if the audit emit fails we
    * do NOT deliver the field value to the caller.  The buffer is
    * cleared and the error is propagated so the caller sees that the
    * read was refused.                                                 */
   if( errCode == HB_SUCCESS && pEx->fAudited && pEx->fAuditRead &&
       ! pEx->fAuditInFlight )
   {
      char       szField[ 32 ];
      HB_ERRCODE rcEmit;
      PHB_ITEM   pExtras = NULL;
      HB_BOOL    fIsMemo;
      szField[ 0 ] = '\0';
      SUPER_FIELDNAME( pArea, uiIndex, szField );
      fIsMemo = ( uiIndex >= 1 && uiIndex <= pArea->uiFieldCount &&
                  ( pArea->lpFields[ uiIndex - 1 ].uiType == HB_FT_MEMO ||
                    pArea->lpFields[ uiIndex - 1 ].uiType == HB_FT_ANY ) );
      if( fIsMemo )
      {
         PHB_ITEM pKey = hb_itemPutC( NULL, "is_memo" );
         PHB_ITEM pVal = hb_itemPutL( NULL, HB_TRUE );
         pExtras = hb_hashNew( NULL );
         hb_hashAdd( pExtras, pKey, pVal );
         hb_itemRelease( pKey );
         hb_itemRelease( pVal );
      }
      rcEmit = hb_cdxexAuditEmit( pEx, CDXEX_CMD_GETVALUE, szField,
                                  NULL, pItem, pExtras );
      if( pExtras )
         hb_itemRelease( pExtras );
      if( rcEmit != HB_SUCCESS )
      {
         hb_itemClear( pItem );
         errCode = HB_FAILURE;
      }
   }

   return errCode;
}

/* putValue (Fase 3): encrypt memo content; delegate to SUPER_PUTVALUE
 * with pRecord in CLEAR state.  No re-encrypt on exit. */
static HB_ERRCODE hb_cdxexPutValue( AREAP pArea, HB_USHORT uiIndex,
                                    PHB_ITEM pItem )
{
   LPCDXEXAREA pEx  = ( LPCDXEXAREA ) pArea;
   DBFAREAP    pDbf = &pEx->cdxarea.dbfarea;
   HB_ERRCODE  errCode;
   PHB_ITEM    pEncItem = NULL;
   PHB_ITEM    pOldItem = NULL;
   HB_BOOL     bMemo;

   if( hb_cdxexAuditBlockedByError( pEx ) )
   {
      hb_errRT_BASE( EG_WRITE, 2030,
         "DBFCDXEX audit sink has previously failed on this work area; "
         "write refused until the table is closed and reopened",
         "DBFCDXEX_PUTVALUE", 0 );
      return HB_FAILURE;
   }

   /* Capture old value for audit (typed compare).  Routes through SELF
    * (our own getValue) so memos decrypt correctly.  Anti-recursion flag
    * prevents a GETVALUE audit event for this synthetic read.             */
   if( pEx->fAudited && ! pEx->fAuditInFlight && ! pArea->fEof &&
       pDbf->ulRecNo != 0 )
   {
      pOldItem = hb_itemNew( NULL );
      pEx->fAuditInFlight = HB_TRUE;
      if( SELF_GETVALUE( pArea, uiIndex, pOldItem ) != HB_SUCCESS )
      {
         hb_itemRelease( pOldItem );
         pOldItem = NULL;
      }
      pEx->fAuditInFlight = HB_FALSE;
   }

   if( ! pEx->fCryptoActive || ! pEx->fOnDiskEncrypted || pArea->fEof || pDbf->ulRecNo == 0 )
   {
      errCode = SUPER_PUTVALUE( pArea, uiIndex, pItem );
      goto audit_and_return;
   }

   bMemo = ( uiIndex >= 1 && uiIndex <= pArea->uiFieldCount &&
             ( pArea->lpFields[ uiIndex - 1 ].uiType == HB_FT_MEMO ||
               pArea->lpFields[ uiIndex - 1 ].uiType == HB_FT_ANY ) );

   /* Non-string memos (arrays, dates, numbers, ...) would reach the FPT
    * in clear because the parent serializes them with native type tags
    * that we cannot encrypt without breaking the on-disk format.  Reject
    * explicitly rather than leak content silently.                        */
   if( bMemo && ! HB_IS_STRING( pItem ) && ! HB_IS_NIL( pItem ) )
   {
      if( pOldItem )
         hb_itemRelease( pOldItem );
      hb_errRT_BASE( EG_UNSUPPORTED, 2013,
         "Non-string memo values are not supported on encrypted "
         "DBFCDXEX tables; serialize to a string before REPLACE",
         "DBFCDXEX_PUTVALUE", 0 );
      return HB_FAILURE;
   }

   if( bMemo && HB_IS_STRING( pItem ) )
   {
      HB_SIZE    nLen   = hb_itemGetCLen( pItem );
      HB_BYTE *  pBuf   = ( HB_BYTE * ) hb_xgrab( nLen + 1 );
      HB_FOFFSET nNonce = HB_CDXEX_MEMO_BASE +
                          ( HB_FOFFSET ) ( ( HB_ULONGLONG ) pDbf->ulRecNo << 16 ) +
                          ( HB_FOFFSET ) uiIndex;

      memcpy( pBuf, hb_itemGetCPtr( pItem ), nLen );
      pBuf[ nLen ] = 0;
      HB_CDXEX_HOOK_DBF_MEMO( pEx, pBuf, nLen, nNonce, HB_TRUE );
      pEncItem = hb_itemNew( NULL );
      hb_itemPutCL( pEncItem, ( const char * ) pBuf, nLen );
      hb_xfree( pBuf );
   }

   hb_cdxexEnsureDecrypted( pEx );
   errCode = SUPER_PUTVALUE( pArea, uiIndex, pEncItem ? pEncItem : pItem );

   if( pEncItem )
      hb_itemRelease( pEncItem );

audit_and_return:
   if( errCode == HB_SUCCESS && pEx->fAudited && ! pEx->fAuditInFlight )
   {
      HB_BOOL fChanged = HB_TRUE;
      if( pOldItem )
         fChanged = ! hb_itemEqual( pOldItem, pItem );
      if( fChanged )
      {
         char     szField[ 32 ];
         PHB_ITEM pExtras = NULL;
         HB_BOOL  fIsMemo;
         szField[ 0 ] = '\0';
         SUPER_FIELDNAME( pArea, uiIndex, szField );
         fIsMemo = ( uiIndex >= 1 && uiIndex <= pArea->uiFieldCount &&
                     ( pArea->lpFields[ uiIndex - 1 ].uiType == HB_FT_MEMO ||
                       pArea->lpFields[ uiIndex - 1 ].uiType == HB_FT_ANY ) );
         if( fIsMemo )
         {
            PHB_ITEM pKey = hb_itemPutC( NULL, "is_memo" );
            PHB_ITEM pVal = hb_itemPutL( NULL, HB_TRUE );
            pExtras = hb_hashNew( NULL );
            hb_hashAdd( pExtras, pKey, pVal );
            hb_itemRelease( pKey );
            hb_itemRelease( pVal );
         }
         if( hb_cdxexAuditEmit( pEx, CDXEX_CMD_PUTVALUE, szField,
                                 pOldItem, pItem, pExtras ) != HB_SUCCESS )
            errCode = HB_FAILURE;
         if( pExtras )
            hb_itemRelease( pExtras );
      }
   }
   if( pOldItem )
      hb_itemRelease( pOldItem );

   return errCode;
}

/* putRec (Fase 3): called by hb_dbfWriteRecord (goCold flush) with
 * pBuffer == NULL to write pRecord to disk.  If pRecord is clear, encrypt
 * in place before the parent writes it and leave pRecord encrypted; the
 * next field access will re-decrypt via EnsureDecrypted.  For non-NULL
 * pBuffer (external replace, rare) we do not touch pRecord; SUPER copies
 * pBuffer into pRecord verbatim and we mark pRecord as clear (caller
 * provided clear bytes). */
static HB_ERRCODE hb_cdxexPutRec( AREAP pArea, const HB_BYTE * pBuffer )
{
   LPCDXEXAREA pEx  = ( LPCDXEXAREA ) pArea;
   DBFAREAP    pDbf = &pEx->cdxarea.dbfarea;
   HB_ERRCODE  errCode;

   if( pBuffer != NULL )
   {
      errCode = SUPER_PUTREC( pArea, pBuffer );
      if( errCode == HB_SUCCESS && pEx->fCryptoActive && pEx->fOnDiskEncrypted )
      {
         pEx->fRecClear = HB_TRUE;
         pEx->pDecBuf   = pDbf->pRecord;
         pEx->ulDecRec  = pDbf->ulRecNo;
      }
      return errCode;
   }

   if( ! pEx->fCryptoActive || ! pEx->fOnDiskEncrypted || ! pEx->pEngine ||
       pArea->fEof || pDbf->ulRecNo == 0 )
      return SUPER_PUTREC( pArea, pBuffer );

   if( pEx->fRecClear )
   {
      HB_CDXEX_HOOK_DBF_REC( pEx, pDbf->pRecord, pDbf->uiRecordLen,
                             HB_CDXEX_DBF_BASE + ( HB_FOFFSET ) pDbf->ulRecNo,
                             HB_TRUE );
      pEx->fRecClear = HB_FALSE;   /* pRecord now matches on-disk ciphertext */
   }

   errCode = SUPER_PUTREC( pArea, pBuffer );
   return errCode;
}

/* structSize: return size of our extended work area */
static HB_ERRCODE hb_cdxexStructSize( AREAP pArea, HB_USHORT * uiSize )
{
   HB_SYMBOL_UNUSED( pArea );
   *uiSize = sizeof( CDXEXAREA );
   return HB_SUCCESS;
}

/* newArea: initialise the extended fields after the parent initialises   */
static HB_ERRCODE hb_cdxexNewArea( AREAP pArea )
{
   HB_ERRCODE  errCode = SUPER_NEW( pArea );

   if( errCode == HB_SUCCESS )
   {
      LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;
      pEx->pEngine          = NULL;
      memset( pEx->aKey,  0, sizeof( pEx->aKey  ) );
      memset( pEx->aSalt, 0, sizeof( pEx->aSalt ) );
      pEx->ullSaltNonce     = 0;
      pEx->szPendPass[ 0 ]  = '\0';
      pEx->fCryptoActive    = HB_FALSE;
      pEx->fOnDiskEncrypted = HB_FALSE;
      pEx->fRecClear        = HB_FALSE;
      pEx->pDecBuf          = NULL;
      pEx->ulDecRec         = 0;
      pEx->fAudited         = HB_FALSE;
      pEx->fAuditRead       = HB_FALSE;
      pEx->fAuditInFlight   = HB_FALSE;
      pEx->fAuditSinkError  = HB_FALSE;
      /* #DBFCDXEX 2.2 paso 1 — per-area hook context, populated at OPEN. */
      pEx->pCtxPageHook     = NULL;
      pEx->pCtxDataHook     = NULL;
      pEx->pCtxSortHook     = NULL;
      pEx->pCtxSessHook     = NULL;
   }
   return errCode;
}

/* Compute ullSaltNonce = first 8 bytes of aSalt as little-endian u64.
 * Used to XOR the AES-CTR nonce so same password+different salt produce
 * independent keystreams per file.                                        */
static void hb_cdxexSaltNonceRecompute( LPCDXEXAREA pEx )
{
   HB_ULONGLONG n = 0;
   int          i;
   for( i = 7; i >= 0; i-- )
      n = ( n << 8 ) | ( HB_ULONGLONG ) pEx->aSalt[ i ];
   pEx->ullSaltNonce = n;
}

/* Derive the AES key from pEx->szPendPass + pEx->aSalt, dispatching on
 * pEx->bFmtVer:
 *   0x01 -> single HMAC-SHA256 over the full 10-byte salt (legacy, engine).
 *   0x02 -> PBKDF2-HMAC-SHA256 with the 8-byte salt prefix and
 *           pEx->u16IterKib * 1024 iterations (opt-in).
 * Password is retained in pEx->szPendPass so later salt rotations
 * (Encrypt/DecryptTable, Pack) can re-derive.  Zeroed at Close/NewArea.
 *
 * Returns HB_TRUE on success. HB_FALSE means the underlying primitive
 * failed -- callers MUST propagate this as an error. fCryptoActive stays
 * FALSE in that case.                                                     */
static HB_BOOL hb_cdxexDeriveKey( LPCDXEXAREA pEx )
{
   HB_BOOL fOk = HB_FALSE;

   if( ! pEx->pEngine )
      return HB_FALSE;

   if( pEx->bFmtVer == HB_CDXEX_HDR_FMT_VER_V2 )
   {
      HB_U32 u32Iter = ( HB_U32 ) pEx->u16IterKib *
                       ( HB_U32 ) HB_CDXEX_PBKDF2_UNIT;
      if( u32Iter == 0 )
         return HB_FALSE;
      fOk = s_aesDerivePBKDF2( pEx->szPendPass,
                               pEx->aSalt, HB_CDXEX_HDR_SALT_LEN_V2,
                               u32Iter, pEx->aKey );
   }
   else if( pEx->pEngine->fn_derive )
   {
      fOk = pEx->pEngine->fn_derive( pEx->szPendPass,
                                     pEx->aSalt, HB_CDXEX_HDR_SALT_LEN,
                                     pEx->aKey );
   }

   if( ! fOk )
   {
      pEx->fCryptoActive = HB_FALSE;
      return HB_FALSE;
   }
   hb_cdxexSaltNonceRecompute( pEx );
   pEx->fCryptoActive = HB_TRUE;
   return HB_TRUE;
}

/* Resolve password for this USE/CREATE and stash into pEx.
 *   Pending (one-shot, armed by USE ... PASSWORD) wins over General.
 *   No password at any layer => table opens plain.
 * Pending is consumed (cleared) regardless of outcome.
 * Key derivation is DEFERRED until the salt is known (read at OPEN,
 * generated fresh at CREATE).                                             */
static void hb_cdxexActivateCrypto( LPCDXEXAREA pEx )
{
   const char *            szPass;
   const HB_CDXEX_ENGINE * pEng;

   if( s_szPendingPass[ 0 ] != '\0' )
      szPass = s_szPendingPass;
   else if( s_szGeneralPass[ 0 ] != '\0' )
      szPass = s_szGeneralPass;
   else
   {
      s_szPendingPass[ 0 ] = '\0';
      return;
   }

   pEng = hb_cdxexFindEngine( "aes256" );
   if( pEng )
   {
      pEx->pEngine = pEng;
      hb_strncpy( pEx->szPendPass, szPass, sizeof( pEx->szPendPass ) - 1 );
      /* Propagate the current global KDF opt-in (fmt + iter) to the area.
       * Open overwrites these from the on-disk fmt byte; Create keeps them
       * so the new file gets stamped with the opt-in format.             */
      pEx->bFmtVer    = s_bGeneralFmt;
      pEx->u16IterKib = s_u16GeneralIterKib;
   }
   s_szPendingPass[ 0 ] = '\0';  /* one-shot consumed */
}

/* open: delegate to SUPER then, if the file is marked encrypted, read salt
 * + canary and verify the password EXACTLY via s_cdxexCanaryPlain.
 *
 * Fase 0 fixes:
 *   C-2  table marked encrypted but no password active => error 2017
 *        (never read/write as plain, byte-exact file preserved).
 *   A-5  probe replaced by canary decrypt == s_cdxexCanaryPlain.  Works
 *        on empty tables and has ~1/2^32 random-match probability.
 *   B-5  format version byte (0x17) carried in the header. */
static HB_ERRCODE hb_cdxexOpen( AREAP pArea, LPDBOPENINFO pOpenInfo )
{
   LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;
   HB_ERRCODE  errCode;
   HB_BYTE     hdr[ 32 ];
   HB_BOOL     fHdrRead = HB_FALSE;
   HB_BOOL     fMarked  = HB_FALSE;

   /* #DBFCDXEX 2.2 paso 7 — bind DBFCDXEX's own hooks directly into the
    * area, without going through the global registry.  The global is no
    * longer touched by DBFCDXEX: USRRDDs register there for their own
    * (non-DBFCDXEX) areas.  Decorating a DBFCDXEX area from outside will
    * land in paso 9 via an explicit per-area API.                       */
   pEx->pCtxPageHook = hb_cdxexPageHook;
   pEx->pCtxDataHook = hb_cdxexDbfDataHook;
   pEx->pCtxSortHook = hb_cdxexSortHook;
   pEx->pCtxSessHook = cdxex_audit_default_session_hook();

   /* Detect an interrupted PACK: the .pack.lock sidecar is only present
    * if a previous DBFCDXEX_PACK crashed before completing re-encryption.
    * Refuse to open rather than read half-encrypted records. */
   if( pOpenInfo && pOpenInfo->abName )
   {
      HB_SIZE nLen  = strlen( pOpenInfo->abName );
      HB_SIZE nExt  = strlen( HB_CDXEX_PACK_LOCK_EXT );
      char *  szLck = ( char * ) hb_xgrab( nLen + nExt + 1 );
      memcpy( szLck, pOpenInfo->abName, nLen );
      memcpy( szLck + nLen, HB_CDXEX_PACK_LOCK_EXT, nExt + 1 );
      if( hb_fileExists( szLck, NULL ) )
      {
         hb_xfree( szLck );
         hb_errRT_BASE( EG_OPEN, 2016,
            "DBFCDXEX_PACK was interrupted; table may be inconsistent. "
            "Restore from backup and delete the .pack.lock sidecar.",
            "DBFCDXEX_OPEN", 0 );
         hb_cdxexAuditOpenDenied( pOpenInfo, 2016 );
         return HB_FAILURE;
      }
      hb_xfree( szLck );
   }

   hb_cdxexActivateCrypto( pEx );

   /* Pre-probe DBF header BEFORE SUPER_OPEN.  SUPER_OPEN auto-opens the
    * production .cdx and reads its pages; our CDX decrypt hook only fires
    * when fCryptoActive && fOnDiskEncrypted are set, so for an encrypted
    * table those flags MUST be active before SUPER_OPEN runs.  Without
    * this pre-probe, the first auto-open of an existing encrypted CDX
    * reads ciphertext as plaintext and page-0 parsing loops forever.
    *
    * Resolve the default .dbf extension the same way dbf1.c does so the
    * probe hits the real file when abName was passed without extension.  */
   if( pOpenInfo && pOpenInfo->abName )
   {
      char       szProbe[ HB_PATH_MAX ];
      PHB_FNAME  pFN;
      PHB_FILE   pProbe;

      hb_strncpy( szProbe, pOpenInfo->abName, sizeof( szProbe ) - 1 );
      pFN = hb_fsFNameSplit( szProbe );
      if( ! pFN->szExtension )
      {
         pFN->szExtension = ".dbf";
         hb_fsFNameMerge( szProbe, pFN );
      }
      hb_xfree( pFN );

      pProbe = hb_fileExtOpen( szProbe, NULL,
                               FO_READ | FO_DENYNONE | FXO_SHARELOCK,
                               NULL, NULL );
      if( pProbe )
      {
         if( hb_fileReadAt( pProbe, hdr, 32, 0 ) == 32 )
         {
            fHdrRead = HB_TRUE;
            fMarked  = HB_CDXEX_HDR_HAS_MARK( hdr );
         }
         hb_fileClose( pProbe );
      }
   }

   if( fHdrRead && fMarked )
   {
      /* C-2: table marked encrypted but no password => refuse. Reading or
       * writing on an unlocked encrypted table would corrupt it silently. */
      if( ! ( pEx->pEngine && pEx->szPendPass[ 0 ] ) )
      {
         hb_errRT_BASE( EG_OPEN, 2017,
            "Password required: table is encrypted but no DBFCDXEX "
            "password is active (call CDXEx_Setup or USE ... PASSWORD)",
            "DBFCDXEX_OPEN", 0 );
         hb_cdxexAuditOpenDenied( pOpenInfo, 2017 );
         return HB_FAILURE;
      }

      /* Arm crypto state BEFORE SUPER_OPEN so page-0 of any auto-opened
       * production CDX is decrypted by our hook on first read.
       *
       * Read format byte to decide KDF path:
       *   0x02 -> PBKDF2, salt is 8 B at 0x0C..0x13 + iter u16 LE at 0x14.
       *   else -> fmt 0x01, salt is 10 B at 0x0C..0x15 (legacy).
       * Any other value fails the canary check below and raises 2009.    */
      pEx->bFmtVer = hdr[ HB_CDXEX_HDR_FMT_OFS ];
      if( pEx->bFmtVer == HB_CDXEX_HDR_FMT_VER_V2 )
      {
         memset( pEx->aSalt, 0, HB_CDXEX_HDR_SALT_LEN );
         memcpy( pEx->aSalt, hdr + HB_CDXEX_HDR_SALT_OFS,
                 HB_CDXEX_HDR_SALT_LEN_V2 );
         pEx->u16IterKib = ( HB_U16 )
            ( ( HB_U16 ) hdr[ HB_CDXEX_HDR_ITER_OFS     ] |
              ( ( HB_U16 ) hdr[ HB_CDXEX_HDR_ITER_OFS + 1 ] << 8 ) );
         if( pEx->u16IterKib == 0 )
         {
            hb_errRT_BASE( EG_OPEN, 2018,
               "Encrypted header declares fmt 0x02 but iteration counter "
               "is zero (file corrupted or truncated)",
               "DBFCDXEX_OPEN", 0 );
            hb_cdxexAuditOpenDenied( pOpenInfo, 2018 );
            return HB_FAILURE;
         }
      }
      else
      {
         memcpy( pEx->aSalt, hdr + HB_CDXEX_HDR_SALT_OFS,
                 HB_CDXEX_HDR_SALT_LEN );
         pEx->u16IterKib = 0;
      }
      pEx->fOnDiskEncrypted = HB_TRUE;
      if( ! hb_cdxexDeriveKey( pEx ) )
      {
         pEx->fOnDiskEncrypted = HB_FALSE;
         hb_errRT_BASE( EG_OPEN, 2005,
            "Key derivation failed (crypto primitive unavailable)",
            "DBFCDXEX_OPEN", 0 );
         hb_cdxexAuditOpenDenied( pOpenInfo, 2005 );
         return HB_FAILURE;
      }

      /* Verify canary BEFORE SUPER_OPEN.  A wrong password derives a wrong
       * key; if we let SUPER_OPEN run it would auto-open the production
       * .cdx and the decrypt hook would feed garbage to the CDX page-0
       * parser, which loops forever on invalid tree data.  The canary is
       * stored in the DBF header (already in hdr[]) so we don't need any
       * file I/O beyond the pre-probe we just did.                       */
      {
         HB_BYTE canary[ HB_CDXEX_HDR_CANARY_LEN ];

         memcpy( canary, hdr + HB_CDXEX_HDR_CANARY_OFS,
                 HB_CDXEX_HDR_CANARY_LEN );
         HB_CDXEX_DECRYPT( pEx, canary, HB_CDXEX_HDR_CANARY_LEN,
                           HB_CDXEX_CANARY_BASE );

         if( memcmp( canary, s_cdxexCanaryPlain,
                     HB_CDXEX_HDR_CANARY_LEN ) != 0 )
         {
            pEx->fOnDiskEncrypted = HB_FALSE;
            pEx->fCryptoActive    = HB_FALSE;
            pEx->szPendPass[ 0 ]  = '\0';
            hb_errRT_BASE( EG_OPEN, 2009,
               "Invalid password", "DBFCDXEX_OPEN", 0 );
            hb_cdxexAuditOpenDenied( pOpenInfo, 2009 );
            return HB_FAILURE;
         }
      }

      /* T4: Detect legacy plain .cdx when table is marked encrypted.
       * If the production .cdx exists but its page 0 is NOT encrypted,
       * SUPER_OPEN would feed plaintext through our decrypt hook, producing
       * garbage and triggering EDBF_CORRUPT with EF_CANDEFAULT -- which
       * calls the terminal error handler and hangs non-interactive processes.
       *
       * Detection: a plain CDX page 0 has fixed-value fields at known offsets
       * (headerLen = 0x0400, pageLen = 0x0200).  Reading raw bytes directly
       * from disk and comparing them to those constants reveals whether the
       * file is in clear; ciphertext at those offsets is effectively random. */
      if( pOpenInfo && pOpenInfo->abName )
      {
         char       szCdx[ HB_PATH_MAX ];
         PHB_FNAME  pCdxFN;
         PHB_FILE   pCdx;

         hb_strncpy( szCdx, pOpenInfo->abName, sizeof( szCdx ) - 1 );
         pCdxFN = hb_fsFNameSplit( szCdx );
         pCdxFN->szExtension = ".cdx";
         hb_fsFNameMerge( szCdx, pCdxFN );
         hb_xfree( pCdxFN );

         pCdx = hb_fileExtOpen( szCdx, NULL,
                                FO_READ | FO_DENYNONE | FXO_SHARELOCK,
                                NULL, NULL );
         if( pCdx )
         {
            HB_BYTE cdxHdr[ 20 ];
            HB_BOOL fLegacy = HB_FALSE;

            if( hb_fileReadAt( pCdx, cdxHdr, sizeof( cdxHdr ), 0 ) ==
                sizeof( cdxHdr ) )
            {
               HB_USHORT headerLen = HB_GET_LE_UINT16( cdxHdr + 16 );
               HB_USHORT pageLen   = HB_GET_LE_UINT16( cdxHdr + 18 );

               if( headerLen == 0x0400 &&
                   ( pageLen == 0x0200 || pageLen == 0x0400 ||
                     pageLen == 0x0800 || pageLen == 0x1000 ||
                     pageLen == 0x2000 ) )
                  fLegacy = HB_TRUE;
            }
            hb_fileClose( pCdx );

            if( fLegacy )
            {
               pEx->fOnDiskEncrypted = HB_FALSE;
               pEx->fCryptoActive    = HB_FALSE;
               hb_errRT_BASE( EG_OPEN, 2018,
                  "Index file is not encrypted or is incompatible -- "
                  "delete the .cdx and REINDEX, or re-encrypt the table",
                  "DBFCDXEX_OPEN", 0 );
               hb_cdxexAuditOpenDenied( pOpenInfo, 2018 );
               return HB_FAILURE;
            }
         }
      }
   }

   errCode = SUPER_OPEN( pArea, pOpenInfo );
   if( errCode != HB_SUCCESS )
   {
      hb_cdxexAuditOpenDenied( pOpenInfo, ( int ) errCode );
      return errCode;
   }

   /* Plain table opened via DBFCDXEX with an active password: derive a
    * provisional key over the zero salt so fCryptoActive becomes TRUE.
    * fOnDiskEncrypted stays FALSE (not marked), so getRec/putRec/CDX
    * hooks never touch the data.  CDXEX_EncryptTable can later promote
    * the table in place; it regenerates salt + re-derives the real key
    * before writing any ciphertext, so the provisional key is harmless.  */
   if( ! ( fHdrRead && fMarked ) &&
       pEx->pEngine && pEx->szPendPass[ 0 ] )
   {
      memset( pEx->aSalt, 0, HB_CDXEX_HDR_SALT_LEN );
      if( ! hb_cdxexDeriveKey( pEx ) )
         pEx->fCryptoActive = HB_FALSE;  /* best-effort; EncryptTable will error later */
   }

   /* Sprint 2: resolve audit identity + emit OPEN.
    * Sprint 8 Fase C.1: strict policy -- if the OPEN audit emit fails we
    * close the area and propagate HB_FAILURE so the caller does not get
    * a half-audited handle.                                             */
   {
      DBFAREAP pDbf  = &pEx->cdxarea.dbfarea;
      const char * szPath = pDbf->szDataFileName ? pDbf->szDataFileName :
                            ( pOpenInfo && pOpenInfo->abName ? pOpenInfo->abName : "" );
      cdxex_audit_resolve_for( szPath, &pEx->fAudited, &pEx->fAuditRead );
      if( pEx->fAudited )
      {
         HB_ERRCODE rcEmit = hb_cdxexAuditEmit( pEx, CDXEX_CMD_OPEN,
                                                NULL, NULL, NULL, NULL );
         if( rcEmit != HB_SUCCESS )
         {
            SELF_CLOSE( pArea );
            return HB_FAILURE;
         }
      }
   }
   return HB_SUCCESS;
}

/* create: activate crypto, generate random salt, derive key, then delegate.
 * fOnDiskEncrypted is set BEFORE SUPER_CREATE so hb_cdxexWriteDBHeader
 * (called from within SUPER_CREATE) will stamp the salt + marker bit.      */
static HB_ERRCODE hb_cdxexCreate( AREAP pArea, LPDBOPENINFO pOpenInfo )
{
   LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;
   HB_ERRCODE  errCode;

   /* #DBFCDXEX 2.2 paso 7 — bind DBFCDXEX's own hooks directly into the
    * area, no global registry touched.  Same rationale as hb_cdxexOpen.  */
   pEx->pCtxPageHook = hb_cdxexPageHook;
   pEx->pCtxDataHook = hb_cdxexDbfDataHook;
   pEx->pCtxSortHook = hb_cdxexSortHook;
   pEx->pCtxSessHook = cdxex_audit_default_session_hook();

   hb_cdxexActivateCrypto( pEx );
   if( pEx->pEngine && pEx->szPendPass[ 0 ] )
   {
      HB_SIZE nSaltBytes = ( pEx->bFmtVer == HB_CDXEX_HDR_FMT_VER_V2 )
                           ? HB_CDXEX_HDR_SALT_LEN_V2
                           : HB_CDXEX_HDR_SALT_LEN;
      memset( pEx->aSalt, 0, HB_CDXEX_HDR_SALT_LEN );
      hb_cdxexGenRandom( pEx->aSalt, nSaltBytes );
      pEx->fOnDiskEncrypted = HB_TRUE;
      if( ! hb_cdxexDeriveKey( pEx ) )
      {
         pEx->fOnDiskEncrypted = HB_FALSE;
         hb_errRT_BASE( EG_CREATE, 2005,
            "Key derivation failed (crypto primitive unavailable)",
            "DBFCDXEX_CREATE", 0 );
         return HB_FAILURE;
      }
   }
   errCode = SUPER_CREATE( pArea, pOpenInfo );

   if( errCode == HB_SUCCESS )
   {
      DBFAREAP pDbf  = &pEx->cdxarea.dbfarea;
      const char * szPath = pDbf->szDataFileName ? pDbf->szDataFileName :
                            ( pOpenInfo && pOpenInfo->abName ? pOpenInfo->abName : "" );
      cdxex_audit_resolve_for( szPath, &pEx->fAudited, &pEx->fAuditRead );
      if( pEx->fAudited )
      {
         /* Sprint 8 Fase C.1: strict -- fail CREATE if the audit emit
          * fails so the caller does not continue with a half-audited
          * freshly-created table.                                       */
         HB_ERRCODE rcEmit = hb_cdxexAuditEmit( pEx, CDXEX_CMD_CREATE,
                                                NULL, NULL, NULL, NULL );
         if( rcEmit != HB_SUCCESS )
         {
            SELF_CLOSE( pArea );
            return HB_FAILURE;
         }
      }
   }
   return errCode;
}

/* writeDBHeader: with the marker at 0x16 and mirrored into the parent's
 * cached dbfHeader, every SUPER_WRITEDBHEADER already carries salt+marker on
 * disk, so no re-stamp is needed in the steady state.  On the very first
 * header write of a freshly CREATEd table, however, the cache has not yet
 * been poked (hb_cdxexHdrMarker is only called from CDXEX_EncryptTable or
 * from here) -- so we restamp defensively.  Also keeps the invariant in the
 * rare path where some caller wrote into the cache bypassing our mirror.  */
static HB_ERRCODE hb_cdxexWriteDBHeader( AREAP pArea )
{
   LPCDXEXAREA pEx     = ( LPCDXEXAREA ) pArea;
   HB_ERRCODE  errCode = SUPER_WRITEDBHEADER( pArea );

   if( errCode == HB_SUCCESS && pEx->fCryptoActive && pEx->fOnDiskEncrypted )
      hb_cdxexHdrMarker( pEx, HB_TRUE );
   return errCode;
}

/* close: zero crypto state after parent close                            */
static HB_ERRCODE hb_cdxexClose( AREAP pArea )
{
   LPCDXEXAREA pEx     = ( LPCDXEXAREA ) pArea;
   HB_ERRCODE  errCode;
   HB_ERRCODE  auditRc = HB_SUCCESS;

   /* Emit CLOSE BEFORE SUPER_CLOSE so szDataFileName is still valid.  A
    * sink failure is remembered and propagated AFTER SUPER_CLOSE so the
    * table is always actually closed (closing must complete).            */
   if( pEx->fAudited && ! pEx->fAuditSinkError )
   {
      pEx->fAuditInFlight = HB_TRUE;
      auditRc = cdxex_audit_emit_c(
         pEx->cdxarea.dbfarea.szDataFileName ? pEx->cdxarea.dbfarea.szDataFileName : "",
         CDXEX_CMD_CLOSE, NULL, NULL, NULL, NULL, pEx->pCtxSessHook );
      pEx->fAuditInFlight = HB_FALSE;
   }

   errCode = SUPER_CLOSE( pArea );
   if( errCode == HB_SUCCESS && auditRc != HB_SUCCESS )
      errCode = auditRc;

   pEx->pEngine          = NULL;
   memset( pEx->aKey,  0, sizeof( pEx->aKey  ) );
   memset( pEx->aSalt, 0, sizeof( pEx->aSalt ) );
   pEx->ullSaltNonce     = 0;
   pEx->szPendPass[ 0 ]  = '\0';
   pEx->fCryptoActive    = HB_FALSE;
   pEx->fOnDiskEncrypted = HB_FALSE;
   pEx->fRecClear        = HB_FALSE;
   pEx->pDecBuf          = NULL;
   pEx->ulDecRec         = 0;
   pEx->fAudited         = HB_FALSE;
   pEx->fAuditRead       = HB_FALSE;
   pEx->fAuditInFlight   = HB_FALSE;
   pEx->fAuditSinkError  = HB_FALSE;

   return errCode;
}

/* pack on encrypted table (Sprint 2): the parent compacts by moving
 * records to lower slots, which desynchronises nonce = base + recno.
 * Strategy: decrypt-all-in-place -> clear fOnDiskEncrypted -> SUPER_PACK
 * -> generate fresh salt + re-derive key -> re-encrypt-all with new
 * nonce -> set fOnDiskEncrypted + marker.  All indexes are dropped from
 * disk (same contract as EncryptTable/DecryptTable); caller must reindex.
 *
 * Crash safety: a sidecar .pack.lock file is created before any
 * destructive write and removed only on successful completion.  If the
 * process crashes mid-pack, the .lock remains -- hb_cdxexOpen detects
 * it and raises 2016 so the operator can restore a backup rather than
 * read a half-encrypted table. */

static char * hb_cdxexPackLockName( DBFAREAP pDbf )
{
   PHB_ITEM  pFileName;
   HB_SIZE   nLen;
   char *    szLock;
   const char * szBase;

   if( ! pDbf->szDataFileName )
      return NULL;
   szBase = pDbf->szDataFileName;
   nLen   = strlen( szBase );
   {
      HB_SIZE nExt = strlen( HB_CDXEX_PACK_LOCK_EXT );
      szLock = ( char * ) hb_xgrab( nLen + nExt + 1 );
      memcpy( szLock, szBase, nLen );
      memcpy( szLock + nLen, HB_CDXEX_PACK_LOCK_EXT, nExt + 1 );
   }
   HB_SYMBOL_UNUSED( pFileName );
   return szLock;
}

static HB_ERRCODE hb_cdxexPack( AREAP pArea )
{
   LPCDXEXAREA       pEx  = ( LPCDXEXAREA ) pArea;
   DBFAREAP          pDbf = &pEx->cdxarea.dbfarea;
   HB_BYTE *         pBuf = NULL;
   HB_ULONG          i;
   HB_FOFFSET        nOfs;
   HB_ERRCODE        errCode = HB_SUCCESS;
   char *            szLock  = NULL;
   PHB_FILE          pLock   = NULL;
   HB_ULONG          ulBefore = pDbf->ulRecCount;
   LPCDXEX_TAG_META  pIdxSnap = NULL;

   if( hb_cdxexAuditBlockedByError( pEx ) )
   {
      hb_errRT_BASE( EG_WRITE, 2030,
         "DBFCDXEX audit sink has previously failed on this work area",
         "DBFCDXEX_PACK", 0 );
      return HB_FAILURE;
   }

   if( ! pEx->fOnDiskEncrypted )
   {
      errCode = SUPER_PACK( pArea );
      if( errCode == HB_SUCCESS && pEx->fAudited )
      {
         PHB_ITEM pExtras = hb_hashNew( NULL );
         PHB_ITEM pK, pV;
         pK = hb_itemPutC( NULL, "recno_before" ); pV = hb_itemPutNL( NULL, ulBefore );
         hb_hashAdd( pExtras, pK, pV ); hb_itemRelease( pK ); hb_itemRelease( pV );
         pK = hb_itemPutC( NULL, "recno_after" );  pV = hb_itemPutNL( NULL, pDbf->ulRecCount );
         hb_hashAdd( pExtras, pK, pV ); hb_itemRelease( pK ); hb_itemRelease( pV );
         if( hb_cdxexAuditEmit( pEx, CDXEX_CMD_PACK, NULL, NULL, NULL, pExtras ) !=
             HB_SUCCESS )
            errCode = HB_FAILURE;
         hb_itemRelease( pExtras );
      }
      return errCode;
   }

   if( pDbf->fShared )
   {
      hb_errRT_BASE( EG_SHARED, 2010,
         "PACK requires EXCLUSIVE open on encrypted DBFCDXEX tables",
         "DBFCDXEX_PACK", 0 );
      return HB_FAILURE;
   }
   if( pDbf->fReadonly )
   {
      hb_errRT_BASE( EG_READONLY, 2010,
         "PACK requires read/write access", "DBFCDXEX_PACK", 0 );
      return HB_FAILURE;
   }

   if( SELF_GOCOLD( pArea ) != HB_SUCCESS )
      return HB_FAILURE;

   SELF_FLUSH( pArea );
   /* Snapshot index metadata BEFORE drop; we re-create every tag after
    * Phase 3 so the production CDX is rebuilt encrypted with the new key. */
   pIdxSnap = hb_cdxexSnapshotIndexes( pArea );
   hb_cdxexDropIndexes( pArea );

   szLock = hb_cdxexPackLockName( pDbf );
   if( szLock )
   {
      pLock = hb_fileExtOpen( szLock, NULL,
                              FO_READWRITE | FO_EXCLUSIVE | FXO_TRUNCATE,
                              NULL, NULL );
      if( pLock )
      {
         const char * szMsg = "DBFCDXEX pack in progress -- do not open\n";
         hb_fileWriteAt( pLock, szMsg, strlen( szMsg ), 0 );
         hb_fileClose( pLock );
      }
   }

   pBuf = ( HB_BYTE * ) hb_xgrab( pDbf->uiRecordLen );

   /* Phase 1: decrypt every slot in place with the OLD salt/key */
   for( i = 1; i <= pDbf->ulRecCount; i++ )
   {
      nOfs = ( HB_FOFFSET ) pDbf->uiHeaderLen +
             ( HB_FOFFSET ) ( i - 1 ) * ( HB_FOFFSET ) pDbf->uiRecordLen;

      if( hb_fileReadAt( pDbf->pDataFile, pBuf,
                         pDbf->uiRecordLen, nOfs ) != pDbf->uiRecordLen )
      { errCode = HB_FAILURE; break; }

      HB_CDXEX_HOOK_DBF_REC( pEx, pBuf, pDbf->uiRecordLen,
                             HB_CDXEX_DBF_BASE + ( HB_FOFFSET ) i,
                             HB_FALSE );

      if( ! hb_cdxexMemoCrypt( pEx, pBuf, i, HB_FALSE ) )
      { errCode = HB_FAILURE; break; }

      if( hb_fileWriteAt( pDbf->pDataFile, pBuf,
                          pDbf->uiRecordLen, nOfs ) != pDbf->uiRecordLen )
      { errCode = HB_FAILURE; break; }
   }

   if( errCode == HB_SUCCESS )
   {
      HB_BOOL bPrevOnDisk = pEx->fOnDiskEncrypted;

      /* Phase 2: let SUPER_PACK work on cleartext.  Clear the on-disk
       * flag so our writeDBHeader hook does NOT re-stamp the marker,
       * and so SUPER_PUTREC does not re-encrypt record moves. */
      pEx->fOnDiskEncrypted = HB_FALSE;
      pDbf->fValidBuffer    = HB_FALSE;
      pEx->fRecClear        = HB_FALSE;
      pEx->pDecBuf          = NULL;
      pEx->ulDecRec         = 0;

      /* Also wipe the cached marker bit in dbfHeader so SUPER_WRITEDBHEADER
       * (called from inside SUPER_PACK) does not echo it back to disk. */
      ( ( HB_BYTE * ) &pDbf->dbfHeader )[ HB_CDXEX_HDR_MARK_OFS ]
         &= ( HB_BYTE ) ~HB_CDXEX_HDR_MARK_BIT;

      errCode = SUPER_PACK( pArea );

      /* Phase 3: new salt + re-derive key, then re-encrypt every slot
       * with nonce based on the NEW recno. */
      if( errCode == HB_SUCCESS )
      {
         HB_SIZE nSaltBytes = ( pEx->bFmtVer == HB_CDXEX_HDR_FMT_VER_V2 )
                              ? HB_CDXEX_HDR_SALT_LEN_V2
                              : HB_CDXEX_HDR_SALT_LEN;
         memset( pEx->aSalt, 0, HB_CDXEX_HDR_SALT_LEN );
         hb_cdxexGenRandom( pEx->aSalt, nSaltBytes );
         if( ! hb_cdxexDeriveKey( pEx ) )
            errCode = HB_FAILURE;
      }

      if( errCode == HB_SUCCESS )
      {
         /* #DBFCDXEX 2.2 — turn fOnDiskEncrypted back ON *before* the
          * re-encrypt loop.  hb_cdxexDbfDataHook short-circuits when the
          * flag is off (same guard used by reads), so writing records
          * through HB_CDXEX_HOOK_DBF_REC with the flag still cleared left
          * them cleartext on disk while the header carried the encrypted
          * marker — close+reopen then "decrypted" plaintext and returned
          * garbage.  Loop uses direct hb_fileReadAt/WriteAt so no SUPER
          * callback fires; safe to flip the flag here.                   */
         pEx->fOnDiskEncrypted = HB_TRUE;

         for( i = 1; i <= pDbf->ulRecCount; i++ )
         {
            nOfs = ( HB_FOFFSET ) pDbf->uiHeaderLen +
                   ( HB_FOFFSET ) ( i - 1 ) * ( HB_FOFFSET ) pDbf->uiRecordLen;

            if( hb_fileReadAt( pDbf->pDataFile, pBuf,
                               pDbf->uiRecordLen, nOfs ) != pDbf->uiRecordLen )
            { errCode = HB_FAILURE; break; }

            if( ! hb_cdxexMemoCrypt( pEx, pBuf, i, HB_TRUE ) )
            { errCode = HB_FAILURE; break; }

            HB_CDXEX_HOOK_DBF_REC( pEx, pBuf, pDbf->uiRecordLen,
                                   HB_CDXEX_DBF_BASE + ( HB_FOFFSET ) i,
                                   HB_TRUE );

            if( hb_fileWriteAt( pDbf->pDataFile, pBuf,
                                pDbf->uiRecordLen, nOfs ) != pDbf->uiRecordLen )
            { errCode = HB_FAILURE; break; }
         }
      }

      if( errCode == HB_SUCCESS )
      {
         hb_cdxexHdrMarker( pEx, HB_TRUE );
         hb_fileFlush( pDbf->pDataFile, HB_TRUE );
         if( pDbf->pMemoFile )
            hb_fileFlush( pDbf->pMemoFile, HB_TRUE );
         pDbf->fValidBuffer = HB_FALSE;
         pEx->fRecClear     = HB_FALSE;
         pEx->pDecBuf       = NULL;
         pEx->ulDecRec      = 0;

         /* Phase 4: rebuild indexes from the snapshot.  fOnDiskEncrypted
          * is TRUE and the new key is live, so pages written through the
          * DBFCDXEX hooks are encrypted with the new salt/key.            */
         if( pIdxSnap )
            errCode = hb_cdxexRecreateIndexes( pArea, pIdxSnap );
      }
      else
         pEx->fOnDiskEncrypted = bPrevOnDisk;  /* best-effort restore */
   }

   hb_cdxexFreeIndexSnapshot( pIdxSnap );
   hb_xfree( pBuf );

   if( szLock )
   {
      if( errCode == HB_SUCCESS )
         hb_fileDelete( szLock );
      hb_xfree( szLock );
   }

   if( errCode == HB_SUCCESS && pEx->fAudited )
   {
      PHB_ITEM pExtras = hb_hashNew( NULL );
      PHB_ITEM pK, pV;
      pK = hb_itemPutC( NULL, "recno_before" ); pV = hb_itemPutNL( NULL, ulBefore );
      hb_hashAdd( pExtras, pK, pV ); hb_itemRelease( pK ); hb_itemRelease( pV );
      pK = hb_itemPutC( NULL, "recno_after" );  pV = hb_itemPutNL( NULL, pDbf->ulRecCount );
      hb_hashAdd( pExtras, pK, pV ); hb_itemRelease( pK ); hb_itemRelease( pV );
      if( hb_cdxexAuditEmit( pEx, CDXEX_CMD_PACK, NULL, NULL, NULL, pExtras ) !=
          HB_SUCCESS )
         errCode = HB_FAILURE;
      hb_itemRelease( pExtras );
   }

   return errCode;
}

/* Helper: given a destination work area reference, is it a live DBFCDXEX
 * area with an active crypto key ready to encrypt what we write?           */
static HB_BOOL hb_cdxexDstIsEncrypted( AREAP pDstArea )
{
   if( pDstArea && pDstArea->rddID == s_cdxexRddId )
   {
      LPCDXEXAREA pDst = ( LPCDXEXAREA ) pDstArea;
      return pDst->fCryptoActive && pDst->fOnDiskEncrypted;
   }
   return HB_FALSE;
}

/* trans: block COPY TO / APPEND FROM from writing an encrypted table to a
 * plain destination.  The caller must explicitly open/create the dest via
 * DBFCDXEX + CDXEx_Setup to get an encrypted copy.
 *
 * Also strip DBTF_PUTREC from the transfer flags when either side is
 * encrypted.  The DBF fast-path sets DBTF_PUTREC on same-RDD no-memo
 * copies and then copies the raw record bytes via GETREC -> PUTREC with
 * a non-NULL buffer.  Our GETREC does not decrypt, so the ciphertext of
 * the source would be handed to the destination's PUTREC which would
 * then encrypt it a second time with a different salt/nonce -- the
 * resulting file decrypts to garbage and the v4 open probe raises 2009
 * "Invalid password".  (Audit v4b t17/t21 reproduced natively on MSVC64,
 * confirming the symptom is not Wine-specific as previously assumed in
 * doc/decisions-postponed.md section 8.)  Forcing the field-by-field
 * path routes each value through getValue/putValue, which decrypt and
 * re-encrypt correctly via hb_cdxexEnsureDecrypted + putRec goCold.    */
static HB_ERRCODE hb_cdxexTrans( AREAP pArea, LPDBTRANSINFO pTransInfo )
{
   LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;

   if( pEx->fOnDiskEncrypted &&
       pTransInfo && ! hb_cdxexDstIsEncrypted( pTransInfo->lpaDest ) )
   {
      hb_errRT_BASE( EG_UNSUPPORTED, 2011,
         "COPY TO / APPEND FROM would write encrypted data in clear; "
         "open the destination via DBFCDXEX and call CDXEx_Setup first",
         "DBFCDXEX_TRANS", 0 );
      return HB_FAILURE;
   }
   if( pTransInfo &&
       ( pEx->fOnDiskEncrypted ||
         hb_cdxexDstIsEncrypted( pTransInfo->lpaDest ) ) )
      pTransInfo->uiFlags &= ~DBTF_PUTREC;
   return SUPER_TRANS( pArea, pTransInfo );
}

static HB_ERRCODE hb_cdxexTransRec( AREAP pArea, LPDBTRANSINFO pTransInfo )
{
   LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;

   if( pEx->fOnDiskEncrypted &&
       pTransInfo && ! hb_cdxexDstIsEncrypted( pTransInfo->lpaDest ) )
   {
      hb_errRT_BASE( EG_UNSUPPORTED, 2011,
         "COPY TO / APPEND FROM would write encrypted data in clear; "
         "open the destination via DBFCDXEX and call CDXEx_Setup first",
         "DBFCDXEX_TRANSREC", 0 );
      return HB_FAILURE;
   }
   if( pTransInfo &&
       ( pEx->fOnDiskEncrypted ||
         hb_cdxexDstIsEncrypted( pTransInfo->lpaDest ) ) )
      pTransInfo->uiFlags &= ~DBTF_PUTREC;
   return SUPER_TRANSREC( pArea, pTransInfo );
}

/* getValueFile / putValueFile: FIELDGET_FILE / FIELDPUT_FILE bypass
 * get/putValue and talk to the FPT memo directly, so the parent would
 * write the file content in CLEAR into the memo block (or read raw
 * ciphertext into a user file).  Until we implement a transparent
 * encrypt/decrypt path through here, refuse symmetrically with 2014. */
static HB_ERRCODE hb_cdxexGetValueFile( AREAP pArea, HB_USHORT uiIndex,
                                        const char * szFile, HB_USHORT uiMode )
{
   LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;

   if( pEx->fOnDiskEncrypted )
   {
      hb_errRT_BASE( EG_UNSUPPORTED, 2014,
         "Memo file I/O (FIELDGET_FILE) is not supported on encrypted "
         "DBFCDXEX tables; use FIELDGET and write the decrypted value",
         "DBFCDXEX_GETVALUEFILE", 0 );
      return HB_FAILURE;
   }
   return SUPER_GETVALUEFILE( pArea, uiIndex, szFile, uiMode );
}

static HB_ERRCODE hb_cdxexPutValueFile( AREAP pArea, HB_USHORT uiIndex,
                                        const char * szFile, HB_USHORT uiMode )
{
   LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;

   if( pEx->fOnDiskEncrypted )
   {
      hb_errRT_BASE( EG_UNSUPPORTED, 2014,
         "Memo file I/O (FIELDPUT_FILE) is not supported on encrypted "
         "DBFCDXEX tables; read the file into a string and use FIELDPUT",
         "DBFCDXEX_PUTVALUEFILE", 0 );
      return HB_FAILURE;
   }
   return SUPER_PUTVALUEFILE( pArea, uiIndex, szFile, uiMode );
}

/* getRec: Harbour calls SELF_GETREC( area, NULL ) internally as a
 * "make sure the record buffer is loaded" primitive (dbf1.c, dbfcdx1.c
 * CDX indexing path).  That internal probe must succeed, otherwise
 * CDX index ops hang or fail.  Only refuse the EXTERNAL variant
 * (pBuffer != NULL) that would hand the ambiguous raw pRecord to the
 * caller (possibly ciphertext, possibly clear from the lazy-decrypt
 * cache).  For the NULL probe, delegate to the parent. */
static HB_ERRCODE hb_cdxexGetRec( AREAP pArea, HB_BYTE ** pBuffer )
{
   LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;

   if( pBuffer != NULL && pEx->fOnDiskEncrypted )
   {
      hb_errRT_BASE( EG_UNSUPPORTED, 2015,
         "Raw record access (getRec) is not supported on encrypted "
         "DBFCDXEX tables; use FIELDGET to read individual fields",
         "DBFCDXEX_GETREC", 0 );
      return HB_FAILURE;
   }
   return SUPER_GETREC( pArea, pBuffer );
}

/* deleted / deleteRec / recall: the parent reads/writes pRecord[0]
 * directly ('*' marker).  Must guarantee pRecord is in CLEAR state
 * before the parent touches that byte, otherwise we see or write a
 * ciphertext byte.  deleted() is read-only; deleteRec / recall mutate
 * pRecord[0] and mark it dirty => putRec will re-encrypt on goCold. */
static HB_ERRCODE hb_cdxexDeleted( AREAP pArea, HB_BOOL * pDeleted )
{
   LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;

   if( pEx->fCryptoActive && pEx->fOnDiskEncrypted )
      hb_cdxexEnsureDecrypted( pEx );
   return SUPER_DELETED( pArea, pDeleted );
}

static HB_ERRCODE hb_cdxexDeleteRec( AREAP pArea )
{
   LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;
   HB_BOOL     fWasDeleted = HB_FALSE;
   HB_ERRCODE  errCode;

   if( hb_cdxexAuditBlockedByError( pEx ) )
   {
      hb_errRT_BASE( EG_WRITE, 2030,
         "DBFCDXEX audit sink has previously failed on this work area",
         "DBFCDXEX_DELETE", 0 );
      return HB_FAILURE;
   }

   if( pEx->fAudited )
      SUPER_DELETED( pArea, &fWasDeleted );

   if( pEx->fCryptoActive && pEx->fOnDiskEncrypted )
      hb_cdxexEnsureDecrypted( pEx );
   errCode = SUPER_DELETE( pArea );

   if( errCode == HB_SUCCESS && pEx->fAudited && ! fWasDeleted )
   {
      if( hb_cdxexAuditEmit( pEx, CDXEX_CMD_DELETE, NULL, NULL, NULL, NULL ) !=
          HB_SUCCESS )
         errCode = HB_FAILURE;
   }
   return errCode;
}

static HB_ERRCODE hb_cdxexRecall( AREAP pArea )
{
   LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;
   HB_BOOL     fWasDeleted = HB_FALSE;
   HB_ERRCODE  errCode;

   if( hb_cdxexAuditBlockedByError( pEx ) )
   {
      hb_errRT_BASE( EG_WRITE, 2030,
         "DBFCDXEX audit sink has previously failed on this work area",
         "DBFCDXEX_RECALL", 0 );
      return HB_FAILURE;
   }

   if( pEx->fAudited )
      SUPER_DELETED( pArea, &fWasDeleted );

   if( pEx->fCryptoActive && pEx->fOnDiskEncrypted )
      hb_cdxexEnsureDecrypted( pEx );
   errCode = SUPER_RECALL( pArea );

   if( errCode == HB_SUCCESS && pEx->fAudited && fWasDeleted )
   {
      if( hb_cdxexAuditEmit( pEx, CDXEX_CMD_RECALL, NULL, NULL, NULL, NULL ) !=
          HB_SUCCESS )
         errCode = HB_FAILURE;
   }
   return errCode;
}

/* zap: new override for Sprint 2 audit.  Capture the pre-ZAP count in
 * cargo, delegate, and emit after success.  The parent CDX handles the
 * actual truncation (DBF rec count + CDX reindex).                     */
static HB_ERRCODE hb_cdxexZap( AREAP pArea )
{
   LPCDXEXAREA pEx     = ( LPCDXEXAREA ) pArea;
   DBFAREAP    pDbf    = &pEx->cdxarea.dbfarea;
   HB_ULONG    ulBefore = 0;
   HB_ERRCODE  errCode;

   if( hb_cdxexAuditBlockedByError( pEx ) )
   {
      hb_errRT_BASE( EG_WRITE, 2030,
         "DBFCDXEX audit sink has previously failed on this work area",
         "DBFCDXEX_ZAP", 0 );
      return HB_FAILURE;
   }

   if( pEx->fAudited )
      ulBefore = pDbf->ulRecCount;

   errCode = SUPER_ZAP( pArea );

   if( errCode == HB_SUCCESS && pEx->fAudited )
   {
      PHB_ITEM pExtras = hb_hashNew( NULL );
      PHB_ITEM pVal, pKey;

      pKey = hb_itemPutC( NULL, "recno_before" );
      pVal = hb_itemPutNL( NULL, ulBefore );
      hb_hashAdd( pExtras, pKey, pVal );
      hb_itemRelease( pKey ); hb_itemRelease( pVal );

      if( hb_cdxexAuditEmit( pEx, CDXEX_CMD_ZAP, NULL, NULL, NULL, pExtras ) !=
          HB_SUCCESS )
         errCode = HB_FAILURE;
      hb_itemRelease( pExtras );
   }
   return errCode;
}

/* sort: SORT TO <plain destination> on an encrypted source is the same
 * leak as COPY TO -- reject symmetrically.  SORT TO an encrypted dest
 * delegates to the parent (which routes through trans/transRec).          */
static HB_ERRCODE hb_cdxexSort( AREAP pArea, LPDBSORTINFO pSortInfo )
{
   LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;

   if( pEx->fOnDiskEncrypted && pSortInfo &&
       ! hb_cdxexDstIsEncrypted( pSortInfo->dbtri.lpaDest ) )
   {
      hb_errRT_BASE( EG_UNSUPPORTED, 2012,
         "SORT TO would write encrypted data in clear; open the "
         "destination via DBFCDXEX and call CDXEx_Setup first",
         "DBFCDXEX_SORT", 0 );
      return HB_FAILURE;
   }
   return SUPER_SORT( pArea, pSortInfo );
}

/* ======================================================================
   PART 7 - RDDFUNCS table for DBFCDXEX
   Non-NULL entries override; NULL entries inherit from cdxexSuper (DBFCDX).
   ====================================================================== */

static const RDDFUNCS cdxexTable =
{
   /* Movement and positioning */
   ( DBENTRYP_BP )    NULL,  /* bof            */
   ( DBENTRYP_BP )    NULL,  /* eof            */
   ( DBENTRYP_BP )    NULL,  /* found          */
   ( DBENTRYP_V )     NULL,  /* goBottom       */
   ( DBENTRYP_UL )    NULL,  /* go             */
   ( DBENTRYP_I )     NULL,  /* goToId         */
   ( DBENTRYP_V )     NULL,  /* goTop          */
   ( DBENTRYP_BIB )   NULL,  /* seek           */
   ( DBENTRYP_L )     NULL,  /* skip           */
   ( DBENTRYP_L )     NULL,  /* skipFilter     */
   ( DBENTRYP_L )     NULL,  /* skipRaw        */

   /* Data management */
   ( DBENTRYP_VF )    NULL,                    /* addField       */
   ( DBENTRYP_B )     hb_cdxexAppend,          /* append         */
   ( DBENTRYP_I )     NULL,                    /* createFields   */
   ( DBENTRYP_V )     hb_cdxexDeleteRec,       /* deleteRec      */
   ( DBENTRYP_BP )    hb_cdxexDeleted,         /* deleted        */
   ( DBENTRYP_SP )    NULL,                    /* fieldCount     */
   ( DBENTRYP_VF )    NULL,                    /* fieldDisplay   */
   ( DBENTRYP_SSI )   NULL,                    /* fieldInfo      */
   ( DBENTRYP_SCP )   NULL,                    /* fieldName      */
   ( DBENTRYP_V )     NULL,                    /* flush          */
   ( DBENTRYP_PP )    hb_cdxexGetRec,          /* getRec         */
   ( DBENTRYP_SI )    hb_cdxexGetValue,        /* getValue       */
   ( DBENTRYP_SVL )   NULL,  /* getVarLen      */
   ( DBENTRYP_V )     NULL,  /* goCold         */
   ( DBENTRYP_V )     NULL,  /* goHot          */
   ( DBENTRYP_P )     hb_cdxexPutRec,          /* putRec         */
   ( DBENTRYP_SI )    hb_cdxexPutValue,        /* putValue       */
   ( DBENTRYP_V )     hb_cdxexRecall,          /* recall         */
   ( DBENTRYP_ULP )   NULL,  /* recCount       */
   ( DBENTRYP_ISI )   NULL,  /* recInfo        */
   ( DBENTRYP_ULP )   NULL,  /* recNo          */
   ( DBENTRYP_I )     NULL,  /* recId          */
   ( DBENTRYP_S )     NULL,  /* setFieldExtent */

   /* WorkArea/Database management */
   ( DBENTRYP_CP )    NULL,               /* alias      */
   ( DBENTRYP_V )     hb_cdxexClose,      /* close      */
   ( DBENTRYP_VO )    hb_cdxexCreate,     /* create     */
   ( DBENTRYP_SI )    NULL,               /* info       */
   ( DBENTRYP_V )     hb_cdxexNewArea,    /* newarea    */
   ( DBENTRYP_VO )    hb_cdxexOpen,       /* open       */
   ( DBENTRYP_V )     NULL,               /* release    */
   ( DBENTRYP_SP )    hb_cdxexStructSize, /* structSize */
   ( DBENTRYP_CP )    NULL,               /* sysName    */
   ( DBENTRYP_VEI )   NULL,               /* dbEval     */
   ( DBENTRYP_V )     hb_cdxexPack,       /* pack       */
   ( DBENTRYP_LSP )   NULL,               /* packRec    */
   ( DBENTRYP_VS )    hb_cdxexSort,       /* sort       */
   ( DBENTRYP_VT )    hb_cdxexTrans,      /* trans      */
   ( DBENTRYP_VT )    hb_cdxexTransRec,   /* transRec   */
   ( DBENTRYP_V )     hb_cdxexZap,        /* zap        */

   /* Relational Methods */
   ( DBENTRYP_VR )    NULL,  /* childEnd      */
   ( DBENTRYP_VR )    NULL,  /* childStart    */
   ( DBENTRYP_VR )    NULL,  /* childSync     */
   ( DBENTRYP_V )     NULL,  /* syncChildren  */
   ( DBENTRYP_V )     NULL,  /* clearRel      */
   ( DBENTRYP_V )     NULL,  /* forceRel      */
   ( DBENTRYP_SSP )   NULL,  /* relArea       */
   ( DBENTRYP_VR )    NULL,  /* relEval       */
   ( DBENTRYP_SI )    NULL,  /* relText       */
   ( DBENTRYP_VR )    NULL,  /* setRel        */

   /* Order Management */
   ( DBENTRYP_VOI )   NULL,  /* orderListAdd     */
   ( DBENTRYP_V )     NULL,  /* orderListClear   */
   ( DBENTRYP_VOI )   NULL,  /* orderListDelete  */
   ( DBENTRYP_VOI )   NULL,  /* orderListFocus   */
   ( DBENTRYP_V )     NULL,  /* orderListRebuild */
   ( DBENTRYP_VOO )   NULL,  /* orderCondition   */
   ( DBENTRYP_VOC )   NULL,  /* orderCreate      */
   ( DBENTRYP_VOI )   NULL,  /* orderDestroy     */
   ( DBENTRYP_SVOI )  NULL,  /* orderInfo        */

   /* Filters and Scope */
   ( DBENTRYP_V )     NULL,  /* clearFilter */
   ( DBENTRYP_V )     NULL,  /* clearLocate */
   ( DBENTRYP_V )     NULL,  /* clearScope  */
   ( DBENTRYP_VPLP )  NULL,  /* countScope  */
   ( DBENTRYP_I )     NULL,  /* filterText  */
   ( DBENTRYP_SI )    NULL,  /* scopeInfo   */
   ( DBENTRYP_VFI )   NULL,  /* setFilter   */
   ( DBENTRYP_VLO )   NULL,  /* setLocate   */
   ( DBENTRYP_VOS )   NULL,  /* setScope    */
   ( DBENTRYP_VPL )   NULL,  /* skipScope   */
   ( DBENTRYP_B )     NULL,  /* locate      */

   /* Miscellaneous */
   ( DBENTRYP_CC )    NULL,  /* compile   */
   ( DBENTRYP_I )     NULL,  /* error     */
   ( DBENTRYP_I )     NULL,  /* evalBlock */

   /* Network operations */
   ( DBENTRYP_VSP )   NULL,  /* rawLock */
   ( DBENTRYP_VL )    NULL,  /* lock    */
   ( DBENTRYP_I )     NULL,  /* unlock  */

   /* Memofile functions */
   ( DBENTRYP_V )     NULL,  /* closeMemFile  */
   ( DBENTRYP_VO )    NULL,  /* createMemFile */
   ( DBENTRYP_SCCS )  hb_cdxexGetValueFile,   /* getValueFile  */
   ( DBENTRYP_VO )    NULL,                   /* openMemFile   */
   ( DBENTRYP_SCCS )  hb_cdxexPutValueFile,   /* putValueFile  */

   /* Database file header handling */
   ( DBENTRYP_V )     NULL,                       /* readDBHeader  */
   ( DBENTRYP_V )     hb_cdxexWriteDBHeader,      /* writeDBHeader */

   /* Non-WorkArea functions */
   ( DBENTRYP_R )     NULL,  /* init    */
   ( DBENTRYP_R )     NULL,  /* exit    */
   ( DBENTRYP_RVVL )  NULL,  /* drop    */
   ( DBENTRYP_RVVL )  NULL,  /* exists  */
   ( DBENTRYP_RVVVL ) NULL,  /* rename  */
   ( DBENTRYP_RSLV )  NULL,  /* rddInfo */

   /* Special */
   ( DBENTRYP_SVP )   NULL   /* whoCares */
};

/* ======================================================================
   PART 8 - RDD registration

   Two RDDs are registered:

     DBFCDXEXBASE  (private, intermediate)
         Exposes the cdxTable compiled INSIDE this translation unit with
         HB_CDXEX defined, so the CDX page encrypt/decrypt hooks
         (CDXEX_PAGE_ENCRYPT / _DECRYPT macros in dbfcdx1.c) fire for
         every orderCreate/orderListRebuild/page read/page write.

         Do NOT USE ... VIA 'DBFCDXEXBASE' from application code: the
         hooks cast pArea to LPCDXEXAREA and require the extended
         CDXEXAREA layout only present in DBFCDXEX work areas.

     DBFCDXEX      (public)
         Inherits from DBFCDXEXBASE, so inherited order-management
         methods (orderCreate, etc.) that have no override in cdxexTable
         route through the hook-enabled base instead of the plain DBFCDX.

   Before Fase 0 the public RDD inherited directly from "DBFCDX": the
   HB_CDXEX hooks compiled into dbfcdx1.c were dead code because the
   inherited orderCreate/page-read/page-write functions came from the
   plain DBFCDX object file.  CDX pages shipped in clear.  Routing
   through DBFCDXEXBASE makes the hooks live again.
   ====================================================================== */

/* DBFCDXEXBASE: expose cdxTable (with hooks) to the RDD registry.
 *
 * The super buffer MUST be cdxSuper (the static in dbfcdx1.c included
 * above), not a fresh one: every SUPER_* macro inside cdxTable's function
 * bodies expands to (*SUPERTABLE).xxx where SUPERTABLE == &cdxSuper.  If
 * we fill a different buffer, those SUPER_* calls jump through a zeroed
 * table and crash with ACCESS_VIOLATION on first use (first observed:
 * dbCreate -> CDX orderListClear at DBFCDXEX_CREATE).                     */
HB_FUNC_STATIC( DBFCDXEXBASE_GETFUNCTABLE )
{
   RDDFUNCS *  pTable        = ( RDDFUNCS * ) hb_parptr( 2 );
   HB_USHORT * puiCount      = ( HB_USHORT * ) hb_parptr( 1 );
   HB_USHORT * puiSuperRddId = ( HB_USHORT * ) hb_parptr( 5 );

   if( pTable )
   {
      HB_ERRCODE errCode;

      if( puiCount )
         *puiCount = RDDFUNCSCOUNT;

      /* Same inheritance chain the stock DBFCDX uses: DBFFPT -> DBFDBT -> DBF. */
      errCode = hb_rddInheritEx( pTable, &cdxTable, &cdxSuper,
                                 "DBFFPT", puiSuperRddId );
      if( errCode != HB_SUCCESS )
         errCode = hb_rddInheritEx( pTable, &cdxTable, &cdxSuper,
                                    "DBFDBT", puiSuperRddId );
      if( errCode != HB_SUCCESS )
         errCode = hb_rddInheritEx( pTable, &cdxTable, &cdxSuper,
                                    "DBF", puiSuperRddId );
      hb_retni( errCode );
   }
   else
      hb_retni( HB_FAILURE );
}

HB_FUNC_STATIC( DBFCDXEX_GETFUNCTABLE )
{
   RDDFUNCS *  pTable        = ( RDDFUNCS * ) hb_parptr( 2 );
   HB_USHORT * puiCount      = ( HB_USHORT * ) hb_parptr( 1 );
   HB_USHORT   uiRddId       = ( HB_USHORT ) hb_parni( 4 );
   HB_USHORT * puiSuperRddId = ( HB_USHORT * ) hb_parptr( 5 );

   if( pTable )
   {
      HB_ERRCODE errCode;

      if( puiCount )
         *puiCount = RDDFUNCSCOUNT;

      /* Inherit from DBFCDXEXBASE (same cdxTable but with CDX page hooks
       * active) so NULL slots in cdxexTable route through the hooks.      */
      errCode = hb_rddInheritEx( pTable, &cdxexTable, &cdxexSuper,
                                 "DBFCDXEXBASE", puiSuperRddId );
      if( errCode == HB_SUCCESS )
         s_cdxexRddId = uiRddId;

      hb_retni( errCode );
   }
   else
      hb_retni( HB_FAILURE );
}

/* #DBFCDXEX 2.2 — CDX page hook implementation (paso 2).
 * Caller passes pIndex (opaque LPCDXINDEX) directly, so we never need
 * to walk cdxarea.lpIndexes -- important because during ORDCREATE the
 * freshly-allocated index is not yet linked, and walking would miss it.
 * rddID guard keeps unrelated DBFCDX areas safe in case the shared hook
 * pointer is ever reached from a foreign compilation unit.             */
static HB_BOOL hb_cdxexPageHook( void *    pCdxIndex,
                                 HB_ULONG  ulPage,
                                 HB_BYTE * pBuf,
                                 HB_SIZE   nSize,
                                 HB_BOOL   fWrite )
{
   LPCDXINDEX  pIndex = ( LPCDXINDEX ) pCdxIndex;
   LPCDXEXAREA pExArea;

   if( pIndex == NULL || pIndex->pArea == NULL ||
       pIndex->pArea->dbfarea.area.rddID != s_cdxexRddId )
      return HB_TRUE;

   pExArea = ( LPCDXEXAREA ) pIndex->pArea;
   if( ! pExArea->fCryptoActive || ! pExArea->fOnDiskEncrypted ||
       pExArea->pEngine == NULL )
      return HB_TRUE;

   if( fWrite )
      hb_cdxexApplyEncrypt( pExArea, pBuf, nSize, ulPage );
   else
      hb_cdxexApplyDecrypt( pExArea, pBuf, nSize, ulPage );

   return HB_TRUE;
}

/* #DBFCDXEX 2.2 — DBF record + FPT memo data hook (paso 3).
 * Single process-global hook covers both kinds via uKind.  Default
 * implementation here delegates to the same AES-CTR engine that the
 * direct HB_CDXEX_ENCRYPT/DECRYPT macros used before paso 3.  A USRRDD
 * (paso 6) can install its own hook to intercept or reimplement.         */
static HB_BOOL hb_cdxexDbfDataHook( void *      pArea,
                                    HB_FOFFSET  nonce,
                                    HB_UCHAR    uKind,
                                    HB_BYTE *   pBuf,
                                    HB_SIZE     nSize,
                                    HB_BOOL     fWrite )
{
   LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;

   HB_SYMBOL_UNUSED( uKind );   /* same crypto path for REC and MEMO */

   if( pEx == NULL ||
       ( ( AREAP ) pEx )->rddID != s_cdxexRddId ||
       ! pEx->fCryptoActive || ! pEx->fOnDiskEncrypted ||
       pEx->pEngine == NULL )
      return HB_TRUE;

   if( fWrite )
      HB_CDXEX_ENCRYPT( pEx, pBuf, nSize, nonce );
   else
      HB_CDXEX_DECRYPT( pEx, pBuf, nSize, nonce );

   return HB_TRUE;
}

/* #DBFCDXEX 2.2 — CDX REINDEX sort-temp hook (paso 4).
 * Default implementation delegates to hb_cdxexSortCrypt (AES-CTR streaming
 * keyed on absolute file offset).  A USRRDD may install its own hook.    */
static HB_BOOL hb_cdxexSortHook( void *      pCdxArea,
                                 HB_BYTE *   pBuf,
                                 HB_SIZE     nSize,
                                 HB_FOFFSET  nFilePos,
                                 HB_BOOL     fWrite )
{
   LPCDXEXAREA pEx = ( LPCDXEXAREA ) pCdxArea;

   HB_SYMBOL_UNUSED( fWrite );   /* AES-CTR is symmetric */

   if( pEx == NULL ||
       ( ( AREAP ) pEx )->rddID != s_cdxexRddId )
      return HB_TRUE;

   hb_cdxexSortCrypt( pEx, pBuf, nSize, nFilePos );
   return HB_TRUE;
}

static void hb_cdxexRddInit( void * cargo )
{
   HB_SYMBOL_UNUSED( cargo );

   /* Dependency chain: DBF -> DBFFPT -> DBFCDXEXBASE -> DBFCDXEX.
    * DBFCDX (plain) is NOT registered: we never fall back to it. */
   if( hb_rddRegister( "DBF",      RDT_FULL ) <= 1 )
   {
      hb_rddRegister( "DBFFPT",   RDT_FULL );
      if( hb_rddRegister( "DBFCDXEXBASE", RDT_FULL ) <= 1 )
      {
         if( hb_rddRegister( "DBFCDXEX", RDT_FULL ) <= 1 )
         {
            /* #DBFCDXEX 2.2 paso 7 — no global hook registration.  Each
             * area binds its own hooks in hb_cdxexOpen/hb_cdxexCreate; the
             * process-wide registry stays untouched and is left to USRRDD
             * consumers that need to operate on non-DBFCDXEX areas.      */
            return;
         }
      }
   }
   hb_errInternal( HB_EI_RDDINVALID, NULL, NULL, NULL );
}

/* Public entry point - REQUEST DBFCDXEX in .prg pulls this symbol in     */
HB_FUNC( DBFCDXEX ) {}
HB_FUNC( DBFCDXEXBASE ) {}

HB_INIT_SYMBOLS_BEGIN( _hb_dbfcdxex_InitSymbols_ )
{ "DBFCDXEXBASE",              { HB_FS_PUBLIC | HB_FS_LOCAL },
                               { HB_FUNCNAME( DBFCDXEXBASE )              }, NULL },
{ "DBFCDXEXBASE_GETFUNCTABLE", { HB_FS_PUBLIC | HB_FS_LOCAL },
                               { HB_FUNCNAME( DBFCDXEXBASE_GETFUNCTABLE ) }, NULL },
{ "DBFCDXEX",                  { HB_FS_PUBLIC | HB_FS_LOCAL },
                               { HB_FUNCNAME( DBFCDXEX )                  }, NULL },
{ "DBFCDXEX_GETFUNCTABLE",     { HB_FS_PUBLIC | HB_FS_LOCAL },
                               { HB_FUNCNAME( DBFCDXEX_GETFUNCTABLE )     }, NULL }
HB_INIT_SYMBOLS_END( _hb_dbfcdxex_InitSymbols_ )

HB_CALL_ON_STARTUP_BEGIN( _hb_dbfcdxex_rdd_init_ )
   hb_vmAtInit( hb_cdxexRddInit, NULL );
HB_CALL_ON_STARTUP_END( _hb_dbfcdxex_rdd_init_ )

#if defined( HB_PRAGMA_STARTUP )
   #pragma startup _hb_dbfcdxex_InitSymbols_
   #pragma startup _hb_dbfcdxex_rdd_init_
#elif defined( HB_DATASEG_STARTUP )
   #define HB_DATASEG_BODY    HB_DATASEG_FUNC( _hb_dbfcdxex_InitSymbols_ ) \
                              HB_DATASEG_FUNC( _hb_dbfcdxex_rdd_init_ )
   #include "hbiniseg.h"
#endif

/* ======================================================================
   PART 9 - Harbour-visible API
   ====================================================================== */

/*
 * CDXEx_Setup( cPassword [, hOpts] ) -> NIL
 *
 * Sets the application-wide "general" password used by subsequent USE /
 * dbCreate calls on DBFCDXEX areas that do not carry an explicit
 * per-table password.  Sticky: survives across opens until replaced or
 * explicitly cleared (call with no args).
 *
 * Engine is always "aes256".  Optional hOpts (hash) selects the KDF:
 *   "kdf"        => "HMAC" (default, fmt 0x01) or "PBKDF2" (fmt 0x02)
 *   "iterations" => PBKDF2 iteration count (rounded down to multiples of
 *                   1024, clamped to [1024, 67 107 840]).  Required when
 *                   kdf == "PBKDF2"; ignored otherwise.
 *
 * Raises EG_ARG (subcode 2008) if called with an empty / non-string
 * password or invalid opts.  Call with no args to clear both the general
 * password and the KDF opt-in (reverts to fmt 0x01 default).              */
HB_FUNC( CDXEX_SETUP )
{
   if( hb_pcount() == 0 )
   {
      s_szGeneralPass[ 0 ] = '\0';
      s_bGeneralFmt        = HB_CDXEX_HDR_FMT_VER;
      s_u16GeneralIterKib  = 0;
      return;
   }

   {
      const char * szPass    = hb_parc( 1 );
      PHB_ITEM     pOpts     = hb_param( 2, HB_IT_HASH );
      PHB_ITEM     pOptsRaw  = hb_param( 2, HB_IT_ANY );
      HB_BYTE      bFmt      = HB_CDXEX_HDR_FMT_VER;
      HB_U32       u32Iter   = 0;

      if( ! szPass || ! *szPass )
      {
         hb_errRT_BASE( EG_ARG, 2008,
            "Password is required and must be non-empty",
            "CDXEx_Setup", HB_ERR_ARGS_BASEPARAMS );
         return;
      }

      /* Reject >255 chars rather than truncating silently: two passwords
       * that differ past the 255th byte would otherwise unlock the same
       * table.  Keep previous state untouched on reject.                 */
      if( strlen( szPass ) > sizeof( s_szGeneralPass ) - 1 )
      {
         hb_errRT_BASE( EG_ARG, 2008,
            "Password exceeds maximum length (255 bytes)",
            "CDXEx_Setup", HB_ERR_ARGS_BASEPARAMS );
         return;
      }

      /* 2nd arg, if present, must be a hash.  Silent accept of anything
       * else hid typos like CDXEx_Setup(cPass, "PBKDF2").               */
      if( pOptsRaw && ! HB_IS_NIL( pOptsRaw ) && ! pOpts )
      {
         hb_errRT_BASE( EG_ARG, 2008,
            "hOpts must be a hash of options (e.g. { \"kdf\" => \"PBKDF2\", "
            "\"iterations\" => 100000 })",
            "CDXEx_Setup", HB_ERR_ARGS_BASEPARAMS );
         return;
      }

      if( pOpts )
      {
         PHB_ITEM pKdf  = hb_hashGetCItemPtr( pOpts, "kdf" );
         PHB_ITEM pIter = hb_hashGetCItemPtr( pOpts, "iterations" );
         HB_SIZE  nLen  = hb_hashLen( pOpts );
         HB_SIZE  i;

         /* Reject unknown keys instead of ignoring them silently.  Typo
          * like "iteration" (missing -s) would otherwise fall back to
          * default without the caller noticing.                           */
         for( i = 1; i <= nLen; ++i )
         {
            PHB_ITEM pKey = hb_hashGetKeyAt( pOpts, i );
            const char * szKey = pKey ? hb_itemGetCPtr( pKey ) : NULL;
            if( ! szKey || ! *szKey )
            {
               hb_errRT_BASE( EG_ARG, 2008,
                  "hOpts contains an invalid (non-string / empty) key",
                  "CDXEx_Setup", HB_ERR_ARGS_BASEPARAMS );
               return;
            }
            if( strcmp( szKey, "kdf" ) != 0 &&
                strcmp( szKey, "iterations" ) != 0 )
            {
               char szMsg[ 128 ];
               hb_snprintf( szMsg, sizeof( szMsg ),
                  "hOpts contains unknown key \"%.60s\" "
                  "(valid: \"kdf\", \"iterations\")", szKey );
               hb_errRT_BASE( EG_ARG, 2008, szMsg,
                  "CDXEx_Setup", HB_ERR_ARGS_BASEPARAMS );
               return;
            }
         }

         if( pKdf )
         {
            const char * szKdf;
            if( ! HB_IS_STRING( pKdf ) )
            {
               hb_errRT_BASE( EG_ARG, 2008,
                  "hOpts[\"kdf\"] must be a string (\"HMAC\" or \"PBKDF2\")",
                  "CDXEx_Setup", HB_ERR_ARGS_BASEPARAMS );
               return;
            }
            szKdf = hb_itemGetCPtr( pKdf );
            if( hb_stricmp( szKdf, "PBKDF2" ) == 0 )
               bFmt = HB_CDXEX_HDR_FMT_VER_V2;
            else if( hb_stricmp( szKdf, "HMAC" ) == 0 ||
                     hb_stricmp( szKdf, "" ) == 0 )
               bFmt = HB_CDXEX_HDR_FMT_VER;
            else
            {
               hb_errRT_BASE( EG_ARG, 2008,
                  "hOpts[\"kdf\"] must be \"HMAC\" or \"PBKDF2\"",
                  "CDXEx_Setup", HB_ERR_ARGS_BASEPARAMS );
               return;
            }
         }

         if( bFmt == HB_CDXEX_HDR_FMT_VER_V2 )
         {
            HB_LONG nIter;

            if( ! pIter )
               nIter = ( HB_LONG ) HB_CDXEX_PBKDF2_ITER_DEF;
            else if( ! HB_IS_NUMERIC( pIter ) )
            {
               hb_errRT_BASE( EG_ARG, 2008,
                  "hOpts[\"iterations\"] must be numeric",
                  "CDXEx_Setup", HB_ERR_ARGS_BASEPARAMS );
               return;
            }
            else
               nIter = hb_itemGetNL( pIter );

            if( nIter < HB_CDXEX_PBKDF2_ITER_MIN ||
                nIter > ( HB_LONG ) HB_CDXEX_PBKDF2_ITER_MAX )
            {
               char szMsg[ 160 ];
               hb_snprintf( szMsg, sizeof( szMsg ),
                  "hOpts[\"iterations\"] = %ld out of range "
                  "[%d, %u]", ( long ) nIter,
                  HB_CDXEX_PBKDF2_ITER_MIN,
                  ( unsigned ) HB_CDXEX_PBKDF2_ITER_MAX );
               hb_errRT_BASE( EG_ARG, 2008, szMsg,
                  "CDXEx_Setup", HB_ERR_ARGS_BASEPARAMS );
               return;
            }

            /* Snap to multiple of HB_CDXEX_PBKDF2_UNIT (1024).  Snapping
             * truncates towards zero; the caller gets the floor, which
             * stays within the validated [MIN, MAX] range.                */
            u32Iter = ( HB_U32 ) ( nIter / HB_CDXEX_PBKDF2_UNIT ) *
                      ( HB_U32 ) HB_CDXEX_PBKDF2_UNIT;
            if( u32Iter < HB_CDXEX_PBKDF2_ITER_MIN )
               u32Iter = HB_CDXEX_PBKDF2_ITER_MIN;
         }
         else if( pIter )
         {
            hb_errRT_BASE( EG_ARG, 2008,
               "hOpts[\"iterations\"] only applies when "
               "hOpts[\"kdf\"] == \"PBKDF2\"",
               "CDXEx_Setup", HB_ERR_ARGS_BASEPARAMS );
            return;
         }
      }

      hb_strncpy( s_szGeneralPass, szPass,
                  sizeof( s_szGeneralPass ) - 1 );
      s_bGeneralFmt       = bFmt;
      s_u16GeneralIterKib = ( HB_U16 ) ( u32Iter / HB_CDXEX_PBKDF2_UNIT );
   }
}

/* Backward-compatible alias — use CDXEx_Setup() in new code */
HB_FUNC( DBFCDXEXSETUP )
{
   HB_FUNC_EXEC( CDXEX_SETUP );
}

/*
 * DbfcdxexSetPendingPass( cPassword ) -> NIL
 *
 * Arms a one-shot override consumed by the next USE/CREATE on a DBFCDXEX
 * area.  Used by the "USE ... PASSWORD <pw>" #command (dbfcdxex.ch) to
 * open a single table with a key other than the general one.  Do NOT call
 * directly from application code -- use the clause.
 *
 * Raises EG_ARG (subcode 2008) on empty / non-string password.            */
HB_FUNC( DBFCDXEXSETPENDINGPASS )
{
   const char * szPass = hb_parc( 1 );

   if( ! szPass || ! *szPass )
   {
      hb_errRT_BASE( EG_ARG, 2008,
         "Password is required and must be non-empty",
         "DbfcdxexSetPendingPass", HB_ERR_ARGS_BASEPARAMS );
      return;
   }

   if( strlen( szPass ) > sizeof( s_szPendingPass ) - 1 )
   {
      hb_errRT_BASE( EG_ARG, 2008,
         "Password exceeds maximum length (255 bytes)",
         "DbfcdxexSetPendingPass", HB_ERR_ARGS_BASEPARAMS );
      return;
   }

   hb_strncpy( s_szPendingPass, szPass,
               sizeof( s_szPendingPass ) - 1 );
}

/* Internal C entry for cdxex_audit.c sinks: arm the per-table pending
 * password without going through the Harbour VM.  Same semantics as
 * DBFCDXEXSETPENDINGPASS but callable from C.                          */
void hb_cdxexSetPendingPasswordC( const char * szPass )
{
   if( ! szPass || ! *szPass )
      return;
   if( strlen( szPass ) > sizeof( s_szPendingPass ) - 1 )
      return;
   hb_strncpy( s_szPendingPass, szPass,
               sizeof( s_szPendingPass ) - 1 );
}

/* Internal C entry for cdxex_audit.c sinks: read the application-wide
 * general password set by CDXEx_Setup().  Returns NULL when none is
 * active.  Used by the audit DBF sink as a fallback when InitAudit was
 * called without a sink-specific password.                             */
const char * hb_cdxexGetGeneralPasswordC( void )
{
   return s_szGeneralPass[ 0 ] ? s_szGeneralPass : NULL;
}

/* Sprint 8 Fase B: refresh audit resolution for a single open area.    */
static HB_ERRCODE s_cdxex_refresh_area_audit( AREAP pArea, void * cargo )
{
   HB_SYMBOL_UNUSED( cargo );
   if( pArea && pArea->rddID == s_cdxexRddId )
   {
      LPCDXEXAREA  pEx   = ( LPCDXEXAREA ) pArea;
      DBFAREAP     pDbf  = &pEx->cdxarea.dbfarea;
      const char * szPath = pDbf->szDataFileName ? pDbf->szDataFileName : "";
      if( szPath && *szPath )
      {
         HB_BOOL fAud = HB_FALSE, fRead = HB_FALSE;
         cdxex_audit_resolve_for( szPath, &fAud, &fRead );
         pEx->fAudited   = fAud;
         pEx->fAuditRead = fRead;
      }
   }
   return HB_SUCCESS;
}

/* Sprint 8 Fase B: iterate every open work area and update
 * fAudited/fAuditRead so CDXEx_Audit() calls made AFTER a USE take
 * effect on the already-open table.                                    */
void hb_cdxexRefreshAuditAll( void )
{
   hb_rddIterateWorkAreas( s_cdxex_refresh_area_audit, NULL );
}

/* Sprint 8 Fase C.4: clear the sticky per-area sink-error flag on
 * every open DBFCDXEX area.  Called from CDXEX_INITAUDIT so a fresh
 * sink lifts the "write refused" state introduced by a previous
 * dispatch failure.                                                    */
static HB_ERRCODE s_cdxex_clear_area_sink_err( AREAP pArea, void * cargo )
{
   HB_SYMBOL_UNUSED( cargo );
   if( pArea && pArea->rddID == s_cdxexRddId )
   {
      LPCDXEXAREA pEx = ( LPCDXEXAREA ) pArea;
      pEx->fAuditSinkError = HB_FALSE;
   }
   return HB_SUCCESS;
}

void hb_cdxexClearAuditSinkErrorAll( void )
{
   hb_rddIterateWorkAreas( s_cdxex_clear_area_sink_err, NULL );
}

/* ======================================================================
   PART 10 - Table management API (similar to AdsEncryptTable / AdsIsTableEncrypted)

   On-disk marker (Fase 2 "ADS-like"):
     - Salt (10 B) stored at header bytes 0x0C..0x15 (DBF "reserved" zone
       that the parent never consults semantically).
     - Encrypted flag = bit 0x02 at byte 28, OR-merged via read-modify-
       write so bit 0x01 (fHasTags / production CDX) is preserved.
     - bVersion stays 0x03 (plain DBF) -- we deliberately avoid 0x06 (SIX)
       to keep the DBF parent from activating its own SIX-crypt code path.

   CDX indexes: EncryptTable and DecryptTable CLOSE and DELETE all open
   CDX files.  The caller must rebuild indexes after either operation.
   ====================================================================== */

/* Helper: is the current work area a live DBFCDXEX area? */
static HB_BOOL hb_cdxexCurArea( LPCDXEXAREA * ppEx )
{
   AREAP pArea = ( AREAP ) hb_rddGetCurrentWorkAreaPointer();
   if( pArea && pArea->rddID == s_cdxexRddId )
   {
      *ppEx = ( LPCDXEXAREA ) pArea;
      return HB_TRUE;
   }
   return HB_FALSE;
}

/* Helper: stamp (or clear) the on-disk encryption header fields.
 *   bSet == HB_TRUE  : writes the 10-byte salt slot at 0x0C..0x15 (salt
 *                      alone for fmt 0x01; salt[0..7] + iter LE at [8..9]
 *                      for fmt 0x02), ORs bit 0x02 at 0x16, writes the
 *                      format version at 0x17, and the encrypted canary
 *                      (4 B at 0x18).  Key must already be derived.
 *   bSet == HB_FALSE : zeroes salt slot, clears marker bit, zeroes
 *                      version and canary so a decrypted table shows no
 *                      trace.
 * Also pokes the parent's cached dbfHeader image at the same offsets so
 * every subsequent SUPER_WRITEDBHEADER carries the marker without any
 * window where the on-disk byte goes back to 0 between the parent write
 * and our restamp. */
static HB_BOOL hb_cdxexHdrMarker( LPCDXEXAREA pEx, HB_BOOL bSet )
{
   DBFAREAP pDbf = &pEx->cdxarea.dbfarea;
   HB_BYTE  saltSlot[ HB_CDXEX_HDR_SALT_LEN ];   /* always 10 B on disk */
   HB_BYTE  canary[ HB_CDXEX_HDR_CANARY_LEN ];
   HB_BYTE  bVer;
   HB_BYTE  b;
   HB_BYTE *pCached;

   if( ! pDbf->pDataFile )
      return HB_FALSE;

   if( bSet )
   {
      if( pEx->bFmtVer == HB_CDXEX_HDR_FMT_VER_V2 )
      {
         /* fmt 0x02: 8-byte salt + 2-byte iter counter LE */
         memcpy( saltSlot, pEx->aSalt, HB_CDXEX_HDR_SALT_LEN_V2 );
         saltSlot[ 8 ] = ( HB_BYTE ) (   pEx->u16IterKib        & 0xFF );
         saltSlot[ 9 ] = ( HB_BYTE ) ( ( pEx->u16IterKib >> 8 ) & 0xFF );
      }
      else
         memcpy( saltSlot, pEx->aSalt, HB_CDXEX_HDR_SALT_LEN );
   }
   else
      memset( saltSlot, 0, HB_CDXEX_HDR_SALT_LEN );

   if( hb_fileWriteAt( pDbf->pDataFile, saltSlot, HB_CDXEX_HDR_SALT_LEN,
                       ( HB_FOFFSET ) HB_CDXEX_HDR_SALT_OFS )
       != HB_CDXEX_HDR_SALT_LEN )
      return HB_FALSE;

   if( hb_fileReadAt( pDbf->pDataFile, &b, 1,
                      ( HB_FOFFSET ) HB_CDXEX_HDR_MARK_OFS ) != 1 )
      return HB_FALSE;

   if( bSet )
      b |=   HB_CDXEX_HDR_MARK_BIT;
   else
      b &= ~ HB_CDXEX_HDR_MARK_BIT;

   if( hb_fileWriteAt( pDbf->pDataFile, &b, 1,
                       ( HB_FOFFSET ) HB_CDXEX_HDR_MARK_OFS ) != 1 )
      return HB_FALSE;

   /* Format version byte (0x17) */
   bVer = bSet ? pEx->bFmtVer : ( HB_BYTE ) 0x00;
   if( hb_fileWriteAt( pDbf->pDataFile, &bVer, 1,
                       ( HB_FOFFSET ) HB_CDXEX_HDR_FMT_OFS ) != 1 )
      return HB_FALSE;

   /* Canary (0x18..0x1B): encrypted copy of s_cdxexCanaryPlain under the
    * current key with HB_CDXEX_CANARY_BASE nonce.  Requires fCryptoActive. */
   if( bSet )
   {
      if( ! pEx->fCryptoActive || ! pEx->pEngine )
         return HB_FALSE;
      memcpy( canary, s_cdxexCanaryPlain, HB_CDXEX_HDR_CANARY_LEN );
      HB_CDXEX_ENCRYPT( pEx, canary, HB_CDXEX_HDR_CANARY_LEN,
                        HB_CDXEX_CANARY_BASE );
   }
   else
      memset( canary, 0, HB_CDXEX_HDR_CANARY_LEN );

   if( hb_fileWriteAt( pDbf->pDataFile, canary, HB_CDXEX_HDR_CANARY_LEN,
                       ( HB_FOFFSET ) HB_CDXEX_HDR_CANARY_OFS )
       != HB_CDXEX_HDR_CANARY_LEN )
      return HB_FALSE;

   /* Mirror into the cached header image so SUPER_WRITEDBHEADER rewrites
    * do not drop our fields.  Accessing the struct as a raw byte buffer is
    * safe: it's exactly 32 bytes laid out to match the on-disk header. */
   pCached = ( HB_BYTE * ) &pDbf->dbfHeader;
   memcpy( pCached + HB_CDXEX_HDR_SALT_OFS,   saltSlot, HB_CDXEX_HDR_SALT_LEN );
   memcpy( pCached + HB_CDXEX_HDR_CANARY_OFS, canary,   HB_CDXEX_HDR_CANARY_LEN );
   pCached[ HB_CDXEX_HDR_FMT_OFS ] = bVer;
   if( bSet )
      pCached[ HB_CDXEX_HDR_MARK_OFS ] |= HB_CDXEX_HDR_MARK_BIT;
   else
      pCached[ HB_CDXEX_HDR_MARK_OFS ] &= ~ HB_CDXEX_HDR_MARK_BIT;

   return HB_TRUE;
}

/* Snapshot the in-memory tag metadata of every open bag.  Must be called
 * BEFORE hb_cdxexDropIndexes, since drop frees the CDXTAG structures.    */
static LPCDXEX_TAG_META hb_cdxexSnapshotIndexes( AREAP pArea )
{
   LPCDXAREA         pCdx  = ( LPCDXAREA ) pArea;
   LPCDXINDEX        pIdx;
   LPCDXEX_TAG_META  pHead = NULL, pTail = NULL;

   for( pIdx = pCdx->lpIndexes; pIdx; pIdx = pIdx->pNext )
   {
      LPCDXTAG pTag;
      for( pTag = pIdx->TagList; pTag; pTag = pTag->pNext )
      {
         LPCDXEX_TAG_META pMeta;
         if( ! pTag->szName || ! pTag->KeyExpr )
            continue;
         pMeta = ( LPCDXEX_TAG_META ) hb_xgrab( sizeof( CDXEX_TAG_META ) );
         memset( pMeta, 0, sizeof( CDXEX_TAG_META ) );
         pMeta->szBag      = hb_strdup( pIdx->szFileName );
         pMeta->szTag      = hb_strdup( pTag->szName );
         pMeta->szKey      = hb_strdup( pTag->KeyExpr );
         pMeta->szFor      = pTag->ForExpr ? hb_strdup( pTag->ForExpr ) : NULL;
         pMeta->fUnique    = pTag->UniqueKey;
         pMeta->fAscending = pTag->AscendKey;
         pMeta->fCustom    = pTag->Custom;
         pMeta->fIgnoreCase = pTag->IgnoreCase;
         if( pTail )
            pTail->pNext = pMeta;
         else
            pHead = pMeta;
         pTail = pMeta;
      }
   }
   return pHead;
}

static void hb_cdxexFreeIndexSnapshot( LPCDXEX_TAG_META pMeta )
{
   while( pMeta )
   {
      LPCDXEX_TAG_META pNext = pMeta->pNext;
      if( pMeta->szBag ) hb_xfree( pMeta->szBag );
      if( pMeta->szTag ) hb_xfree( pMeta->szTag );
      if( pMeta->szKey ) hb_xfree( pMeta->szKey );
      if( pMeta->szFor ) hb_xfree( pMeta->szFor );
      hb_xfree( pMeta );
      pMeta = pNext;
   }
}

/* Recreate indexes from a snapshot via the public SELF_ORDCREATE path.
 * Pages written during ORDCREATE flow through DBFCDXEX hooks; if called
 * with pEx->fOnDiskEncrypted=TRUE (and the new salt/key already in place),
 * the resulting CDX on disk is encrypted with the new key.                */
static HB_ERRCODE hb_cdxexRecreateIndexes( AREAP pArea,
                                            LPCDXEX_TAG_META pMeta )
{
   LPCDXEXAREA pEx     = ( LPCDXEXAREA ) pArea;
   HB_ERRCODE  errCode = HB_SUCCESS;

   while( pMeta && errCode == HB_SUCCESS )
   {
      DBORDERCREATEINFO oci;
      LPDBORDERCONDINFO pCond;
      PHB_ITEM          pExpr;

      /* ORDSETCOND takes ownership of the pointer and frees it later via
       * hb_waOrderCondition, so allocate on the heap and hand it off.     */
      pCond = ( LPDBORDERCONDINFO ) hb_xgrab( sizeof( DBORDERCONDINFO ) );
      memset( pCond, 0, sizeof( DBORDERCONDINFO ) );
      pCond->fActive     = HB_TRUE;
      pCond->fAll        = HB_TRUE;
      pCond->fScoped     = HB_TRUE;
      pCond->fAdditive   = HB_TRUE;
      pCond->fDescending = ! pMeta->fAscending;
      pCond->fCustom     = pMeta->fCustom;
      pCond->abFor       = pMeta->szFor ? hb_strdup( pMeta->szFor ) : NULL;

      if( SELF_ORDSETCOND( pArea, pCond ) != HB_SUCCESS )
      {
         errCode = HB_FAILURE;
         break;
      }

      memset( &oci, 0, sizeof( oci ) );
      pExpr              = hb_itemPutC( NULL, pMeta->szKey );
      oci.lpdbOrdCondInfo = pArea->lpdbOrdCondInfo;
      oci.abBagName       = pMeta->szBag;
      oci.atomBagName     = pMeta->szTag;
      oci.fUnique         = pMeta->fUnique;
      oci.abExpr          = pExpr;
      oci.itmCobExpr      = NULL;

      /* #DBFCDXEX 2.2 paso 8 — route the captured IgnoreCase through the
       * per-area hint so dbfcdx1.c#hb_cdxOrderCreate can force fNoCase
       * for this tag.  SELF_ORDCREATE has no NOCASE field. */
      pEx->fPackNoCaseHint = pMeta->fIgnoreCase;
      if( SELF_ORDCREATE( pArea, &oci ) != HB_SUCCESS )
         errCode = HB_FAILURE;
      pEx->fPackNoCaseHint = HB_FALSE;

      hb_itemRelease( pExpr );

      /* Clear the OrdCondInfo we just installed.  SELF_ORDSETCOND( NULL )
       * frees the previous allocation internally.                         */
      SELF_ORDSETCOND( pArea, NULL );

      pMeta = pMeta->pNext;
   }

   return errCode;
}

/* Helper: close all CDX index files attached to this area and delete them
 * from disk.  Must be called before an in-place encrypt/decrypt pass so
 * that index pages are not left in a mixed (partial) crypto state.       */
static void hb_cdxexDropIndexes( AREAP pArea )
{
   LPCDXAREA  pCdx = ( LPCDXAREA ) pArea;
   DBFAREAP   pDbf = &pCdx->dbfarea;
   LPCDXINDEX pIdx;
   char **    aNames = NULL;
   int        nCount = 0, i;
   HB_BOOL    bPrevHasTags;
   HB_BOOL    bPrevStrict = HB_FALSE;
   LPRDDNODE  pNode;
   PHB_ITEM   pFlag;

   for( pIdx = pCdx->lpIndexes; pIdx; pIdx = pIdx->pNext )
      nCount++;

   if( nCount > 0 )
   {
      aNames = ( char ** ) hb_xgrab( nCount * sizeof( char * ) );
      for( i = 0, pIdx = pCdx->lpIndexes; pIdx; pIdx = pIdx->pNext, i++ )
         aNames[ i ] = hb_strdup( pIdx->szFileName );

      /* Force a FULL close.  SELF_ORDLSTCLEAR uses
       *    (strictStruct ? fHasTags : autOpen)
       * to decide whether to keep the production CDX open.  Under default
       * settings (strictStruct=FALSE, autOpen=TRUE) it keeps the production
       * open -- then SUPER_PACK's SELF_ORDLSTREBUILD would rewrite that CDX
       * while fOnDiskEncrypted=FALSE, producing a cleartext index on disk
       * (the PACK 2018 bug).  Temporarily pin strictStruct=TRUE and
       * fHasTags=FALSE so fAll=TRUE and every index is truly closed.        */
      bPrevHasTags = pDbf->fHasTags;
      pDbf->fHasTags = HB_FALSE;

      pNode = hb_rddGetNode( pArea->rddID );
      pFlag = hb_itemPutL( NULL, HB_TRUE );
      if( pNode )
      {
         SELF_RDDINFO( pNode, RDDI_STRICTSTRUCT, 0, pFlag );
         bPrevStrict = hb_itemGetL( pFlag );
         hb_itemPutL( pFlag, HB_TRUE );
         SELF_RDDINFO( pNode, RDDI_STRICTSTRUCT, 0, pFlag );
      }

      SELF_ORDLSTCLEAR( pArea );

      if( pNode )
      {
         hb_itemPutL( pFlag, bPrevStrict );
         SELF_RDDINFO( pNode, RDDI_STRICTSTRUCT, 0, pFlag );
      }
      hb_itemRelease( pFlag );
      pDbf->fHasTags = bPrevHasTags;

      for( i = 0; i < nCount; i++ )
      {
         if( aNames[ i ] )
         {
            hb_fileDelete( aNames[ i ] );
            hb_xfree( aNames[ i ] );
         }
      }
      hb_xfree( aNames );
   }
}

/*
 * CDXEX_IsTableEncrypted( [cFile] ) → .T. / .F.
 *
 * If cFile is given, opens the file directly and reads the header — no open
 * work area required.  Without cFile, reads from the current work area.
 * Checks the marker bit (0x02) at header offset 0x16.
 */
HB_FUNC( CDXEX_ISTABLEENCRYPTED )
{
   const char * szFile  = hb_parc( 1 );
   HB_BYTE      hdr[ 32 ];
   HB_BOOL      bResult = HB_FALSE;

   if( szFile && *szFile )
   {
      HB_FHANDLE hFH = hb_fsOpen( szFile, FO_READ | FO_DENYNONE );
      if( hFH != FS_ERROR )
      {
         if( hb_fsReadAt( hFH, hdr, 32, 0 ) == 32 )
            bResult = ( HB_CDXEX_HDR_HAS_MARK( hdr ) );
         hb_fsClose( hFH );
      }
   }
   else
   {
      AREAP    pArea = ( AREAP ) hb_rddGetCurrentWorkAreaPointer();
      DBFAREAP pDbf;
      if( pArea )
      {
         pDbf = ( DBFAREAP ) pArea;
         if( pDbf->pDataFile &&
             hb_fileReadAt( pDbf->pDataFile, hdr, 32, 0 ) == 32 )
            bResult = ( HB_CDXEX_HDR_HAS_MARK( hdr ) );
      }
   }
   hb_retl( bResult );
}

/*
 * CDXEx_IsEncrypted( [cAlias] ) → .T. / .F.
 *
 * Returns .T. when the given work area (or the current one if no alias is
 * supplied) was opened by DBFCDXEX with an active crypto key and the
 * on-disk encryption marker set (fCryptoActive && fOnDiskEncrypted).
 *
 * Queries the in-memory runtime state — no disk read needed.
 */
HB_FUNC( CDXEX_ISENCRYPTED )
{
   AREAP       pArea;
   LPCDXEXAREA pEx;

   if( hb_parclen( 1 ) > 0 )
   {
      int iArea = 0;
      hb_rddGetAliasNumber( hb_parc( 1 ), &iArea );
      pArea = iArea > 0 ? ( AREAP ) hb_rddGetWorkAreaPointer( iArea ) : NULL;
   }
   else
   {
      pArea = ( AREAP ) hb_rddGetCurrentWorkAreaPointer();
   }

   if( pArea != NULL && pArea->rddID == s_cdxexRddId )
   {
      pEx = ( LPCDXEXAREA ) pArea;
      hb_retl( pEx->fCryptoActive && pEx->fOnDiskEncrypted );
   }
   else
      hb_retl( HB_FALSE );
}

/*
 * CDXEX_IsOurSign( [cFile] ) → .T. / .F.
 *
 * Returns .T. only when the table looks encrypted by DBFCDXEX specifically:
 *   - bit 0x02 is set at byte 0x16 (encryption marker), AND
 *   - bytes 0x0C..0x15 (10 reserved DBF-spec bytes) are not all zero —
 *     that zone holds our random salt; ADS and other engines leave it 0.
 *
 * Note: a table created by another engine that happens to also set bit 0x02
 * AND write random data to the reserved zone could still cause a false
 * positive, but that combination is highly unlikely in practice.
 */
HB_FUNC( CDXEX_ISOURSIGN )
{
   const char * szFile  = hb_parc( 1 );
   HB_BYTE      hdr[ 32 ];
   HB_BOOL      bRead   = HB_FALSE;
   HB_BOOL      bResult = HB_FALSE;

   if( szFile && *szFile )
   {
      HB_FHANDLE hFH = hb_fsOpen( szFile, FO_READ | FO_DENYNONE );
      if( hFH != FS_ERROR )
      {
         bRead = ( hb_fsReadAt( hFH, hdr, 32, 0 ) == 32 );
         hb_fsClose( hFH );
      }
   }
   else
   {
      AREAP    pArea = ( AREAP ) hb_rddGetCurrentWorkAreaPointer();
      DBFAREAP pDbf;
      if( pArea )
      {
         pDbf = ( DBFAREAP ) pArea;
         if( pDbf->pDataFile )
            bRead = ( hb_fileReadAt( pDbf->pDataFile, hdr, 32, 0 ) == 32 );
      }
   }

   if( bRead &&
       HB_CDXEX_HDR_HAS_MARK( hdr ) )
   {
      int  i;
      for( i = 0; i < HB_CDXEX_HDR_SALT_LEN; i++ )
      {
         if( hdr[ HB_CDXEX_HDR_SALT_OFS + i ] != 0 )
         {
            bResult = HB_TRUE;
            break;
         }
      }
   }
   hb_retl( bResult );
}

/* -------------- CDXEX_Check( cFile, [nLevel=2], [cPass] ) --------------
 *
 *   nLevel = 1  structural only (no password needed)
 *   nLevel = 2  structural + crypto probe (requires password if encrypted)
 *
 * Returns a hash:
 *   "success"   aggregate verdict (logical),
 *   "level"     level actually run,
 *   "records"   nRecs declared in header (0 if header unreadable),
 *   "errors"    count of issues found,
 *   "msgs"      array of strings describing each issue.
 *
 * Does NOT open a work area — reads the file raw.  Safe to call on any
 * .dbf; returns lOk == .F. if the file isn't a DBF at all.
 *
 * Limits: with no MAC we cannot detect byte-flips inside a record.  The
 * crypto probe only verifies that the key opens the first/last few deletion
 * flags AND that field bytes of record 1 look plausible for their type.    */

static HB_BOOL s_cdxexAllZero( const HB_BYTE * p, HB_SIZE n )
{
   HB_SIZE i;
   for( i = 0; i < n; i++ )
      if( p[ i ] != 0 )
         return HB_FALSE;
   return HB_TRUE;
}

/* Validate the on-disk field buffer against the declared type.  Only flags
 * values that *cannot* occur in a well-formed DBF -- blanks are always OK. */
static HB_BOOL s_cdxexFieldLooksValid( char cType, const HB_BYTE * pBuf,
                                       HB_USHORT uiLen )
{
   HB_USHORT i;
   HB_BOOL   fAllSpace = HB_TRUE;

   if( uiLen == 0 )
      return HB_TRUE;

   for( i = 0; i < uiLen; i++ )
      if( pBuf[ i ] != ' ' && pBuf[ i ] != 0 )
      { fAllSpace = HB_FALSE; break; }
   if( fAllSpace )
      return HB_TRUE;   /* blank is a legal value for every type */

   switch( cType )
   {
      case 'N': case 'F':
         for( i = 0; i < uiLen; i++ )
         {
            HB_BYTE b = pBuf[ i ];
            if( ! ( ( b >= '0' && b <= '9' ) ||
                    b == ' ' || b == '.' || b == '-' || b == '+' ||
                    b == 'E' || b == 'e' ) )
               return HB_FALSE;
         }
         return HB_TRUE;

      case 'D':
         if( uiLen != 8 )
            return HB_FALSE;
         for( i = 0; i < 8; i++ )
            if( pBuf[ i ] < '0' || pBuf[ i ] > '9' )
               return HB_FALSE;
         return HB_TRUE;

      case 'L':
         if( uiLen != 1 )
            return HB_FALSE;
         {
            HB_BYTE b = pBuf[ 0 ];
            return b == 'T' || b == 't' || b == 'Y' || b == 'y' ||
                   b == 'F' || b == 'f' || b == 'N' || b == 'n' ||
                   b == '?' || b == ' ';
         }

      default:   /* 'C', 'M', 'V', 'Q', 'P', 'G', 'B' — too liberal to check */
         return HB_TRUE;
   }
}

HB_FUNC( CDXEX_CHECK )
{
   const char *   szFile  = hb_parc( 1 );
   int            nLevel  = hb_parnidef( 2, 2 );
   const char *   szPass  = hb_parc( 3 );
   PHB_ITEM       pResult = hb_hashNew( NULL );
   PHB_ITEM       pMsgs   = hb_itemArrayNew( 0 );
   HB_BOOL        fOk     = HB_TRUE;
   int            nErr    = 0;
   HB_ULONG       nRecs   = 0;
   HB_FHANDLE     hFH;
   HB_BYTE        hdr[ 32 ];
   HB_BYTE *      pFldDef = NULL;
   HB_USHORT      uiHdrLen, uiRecLen, uiFldCnt = 0;
   HB_FOFFSET     nFSize;
   HB_BYTE        bVer;

   #define ERRMSG( s )   do { hb_itemPutCConst( pTmp, ( s ) ); \
                              hb_arrayAdd( pMsgs, pTmp ); \
                              nErr++; fOk = HB_FALSE; } while( 0 )
   PHB_ITEM pTmp = hb_itemNew( NULL );

   if( nLevel < 1 ) nLevel = 1;
   if( nLevel > 2 ) nLevel = 2;

   if( ! szFile || ! *szFile )
   {
      ERRMSG( "no file specified" );
      goto done;
   }

   hFH = hb_fsOpen( szFile, FO_READ | FO_DENYNONE );
   if( hFH == FS_ERROR )
   {
      ERRMSG( "cannot open file" );
      goto done;
   }

   nFSize = hb_fsSeekLarge( hFH, 0, FS_END );
   hb_fsSeek( hFH, 0, FS_SET );

   if( nFSize < 32 || hb_fsReadAt( hFH, hdr, 32, 0 ) != 32 )
   {
      ERRMSG( "file too small or unreadable header" );
      hb_fsClose( hFH );
      goto done;
   }

   /* ----- Level 1: structural checks on 32-byte header + field defs ----- */

   bVer   = hdr[ 0 ];
   nRecs  = ( HB_ULONG ) hdr[ 4 ] |
            ( ( HB_ULONG ) hdr[ 5 ] << 8 ) |
            ( ( HB_ULONG ) hdr[ 6 ] << 16 ) |
            ( ( HB_ULONG ) hdr[ 7 ] << 24 );
   uiHdrLen = ( HB_USHORT ) ( hdr[ 8 ] | ( hdr[ 9 ] << 8 ) );
   uiRecLen = ( HB_USHORT ) ( hdr[ 10 ] | ( hdr[ 11 ] << 8 ) );

   if( bVer != 0x03 && bVer != 0x30 && bVer != 0x31 && bVer != 0x32 &&
       bVer != 0x83 && bVer != 0xF5 && bVer != 0xFB )
      ERRMSG( "unknown DBF version byte" );

   if( uiHdrLen < 33 || ( uiHdrLen - 32 ) % 32 < 1 )
      ERRMSG( "header length not a multiple of 32" );
   else
      uiFldCnt = ( HB_USHORT ) ( ( uiHdrLen - 32 - 1 ) / 32 );

   if( uiRecLen == 0 )
      ERRMSG( "record length is zero" );

   /* file size consistency (header + nRecs * recLen, optional 0x1A terminator) */
   if( uiHdrLen > 0 && uiRecLen > 0 )
   {
      HB_FOFFSET nExp = ( HB_FOFFSET ) uiHdrLen +
                        ( HB_FOFFSET ) nRecs * ( HB_FOFFSET ) uiRecLen;
      if( nFSize < nExp || nFSize > nExp + 1 )
         ERRMSG( "file size does not match header + record_count * record_len" );
   }

   /* read + validate each field descriptor, sum lengths */
   if( uiFldCnt > 0 && uiHdrLen > 32 )
   {
      HB_SIZE   nFldArea = ( HB_SIZE ) uiFldCnt * 32;
      HB_USHORT iFld;
      HB_ULONG  ulSumLen = 1;   /* deletion flag */

      pFldDef = ( HB_BYTE * ) hb_xgrab( nFldArea );
      if( hb_fsReadAt( hFH, pFldDef, nFldArea, 32 ) != nFldArea )
         ERRMSG( "cannot read field descriptors" );
      else
      {
         for( iFld = 0; iFld < uiFldCnt; iFld++ )
         {
            const HB_BYTE * pF = pFldDef + iFld * 32;
            char  cType = ( char ) pF[ 11 ];
            HB_BYTE bLen = pF[ 16 ];
            if( pF[ 0 ] == 0 )
               ERRMSG( "field name is empty" );
            if( cType != 'C' && cType != 'N' && cType != 'F' &&
                cType != 'D' && cType != 'L' && cType != 'M' &&
                cType != 'V' && cType != 'Q' && cType != 'P' &&
                cType != 'G' && cType != 'B' && cType != 'Y' &&
                cType != 'T' && cType != 'I' && cType != '@' && cType != '+' )
               ERRMSG( "field has unknown type" );
            ulSumLen += bLen;
         }
         if( ulSumLen != uiRecLen )
            ERRMSG( "sum of field lengths does not match record length" );
      }
   }

   /* FPT consistency (if .fpt sibling exists and table has memo fields) */
   {
      char *     szFpt = hb_strdup( szFile );
      HB_SIZE    nL    = strlen( szFpt );
      HB_FHANDLE hFpt;
      if( nL >= 4 ) { szFpt[ nL - 3 ] = 'f'; szFpt[ nL - 2 ] = 'p';
                      szFpt[ nL - 1 ] = 't'; }
      hFpt = hb_fsOpen( szFpt, FO_READ | FO_DENYNONE );
      if( hFpt != FS_ERROR )
      {
         HB_BYTE  fpthdr[ 8 ];
         if( hb_fsReadAt( hFpt, fpthdr, 8, 0 ) == 8 )
         {
            HB_ULONG ulNextBlk = ( ( HB_ULONG ) fpthdr[ 0 ] << 24 ) |
                                 ( ( HB_ULONG ) fpthdr[ 1 ] << 16 ) |
                                 ( ( HB_ULONG ) fpthdr[ 2 ] << 8 )  |
                                 ( HB_ULONG ) fpthdr[ 3 ];
            HB_USHORT uiBlkSz  = ( HB_USHORT ) ( ( fpthdr[ 6 ] << 8 ) | fpthdr[ 7 ] );
            HB_FOFFSET nFptSize = hb_fsSeekLarge( hFpt, 0, FS_END );
            if( uiBlkSz == 0 || ( uiBlkSz & 0x3F ) != 0 )
               ERRMSG( "FPT: block size invalid (must be multiple of 64)" );
            else if( ( HB_FOFFSET ) ulNextBlk * ( HB_FOFFSET ) uiBlkSz > nFptSize + uiBlkSz )
               ERRMSG( "FPT: nextBlock * blockSize overflows file" );
         }
         else
            ERRMSG( "FPT: unreadable header" );
         hb_fsClose( hFpt );
      }
      hb_xfree( szFpt );
   }

   /* ----- Level 2: crypto probe ----- */

   if( nLevel >= 2 && fOk &&
       HB_CDXEX_HDR_HAS_MARK( hdr ) )
   {
      HB_BYTE   aSalt[ HB_CDXEX_HDR_SALT_LEN ];
      HB_BYTE   aKey[ 32 ];
      HB_ULONGLONG ullSaltNonce = 0;
      HB_BYTE   bFmtVer   = hdr[ HB_CDXEX_HDR_FMT_OFS ];
      HB_SIZE   nSaltUsed = ( bFmtVer == HB_CDXEX_HDR_FMT_VER_V2 )
                            ? HB_CDXEX_HDR_SALT_LEN_V2
                            : HB_CDXEX_HDR_SALT_LEN;
      HB_BOOL   fKdfOk = HB_FALSE;
      int       i;

      memset( aSalt, 0, HB_CDXEX_HDR_SALT_LEN );
      memcpy( aSalt, hdr + HB_CDXEX_HDR_SALT_OFS, nSaltUsed );

      if( ! szPass || ! *szPass )
         ERRMSG( "table is encrypted but no password given (level 2)" );
      else if( s_cdxexAllZero( hdr + HB_CDXEX_HDR_SALT_OFS, nSaltUsed ) )
         ERRMSG( "salt zone is all zero (table marked encrypted but unsigned)" );
      else
      {
         if( bFmtVer == HB_CDXEX_HDR_FMT_VER_V2 )
         {
            HB_U16 u16Iter = ( HB_U16 )
               ( ( HB_U16 ) hdr[ HB_CDXEX_HDR_ITER_OFS     ] |
                 ( ( HB_U16 ) hdr[ HB_CDXEX_HDR_ITER_OFS + 1 ] << 8 ) );
            if( u16Iter == 0 )
               ERRMSG( "fmt 0x02 iteration counter is zero" );
            else
               fKdfOk = s_aesDerivePBKDF2( szPass, aSalt, nSaltUsed,
                                           ( HB_U32 ) u16Iter *
                                           ( HB_U32 ) HB_CDXEX_PBKDF2_UNIT,
                                           aKey );
         }
         else
            fKdfOk = s_aesDerive( szPass, aSalt, nSaltUsed, aKey );
      }

      if( ! fKdfOk )
      {
         if( fOk )
            ERRMSG( "key derivation failed (crypto primitive unavailable)" );
      }
      else
      {
         for( i = 7; i >= 0; i-- )
            ullSaltNonce = ( ullSaltNonce << 8 ) | ( HB_ULONGLONG ) aSalt[ i ];

         /* deletion-flag probe: first N + last N records */
         if( nRecs == 0 )
         {
            hb_itemPutCConst( pTmp, "empty table -- password not verifiable" );
            hb_arrayAdd( pMsgs, pTmp );
         }
         else if( uiRecLen > 0 )
         {
            HB_ULONG nProbe = nRecs < 5 ? nRecs : 5;
            HB_ULONG aIdx[ 10 ];
            HB_ULONG nIdx = 0;
            HB_ULONG iP, nValid = 0;

            for( iP = 1; iP <= nProbe; iP++ )
               aIdx[ nIdx++ ] = iP;
            if( nRecs > nProbe )
            {
               HB_ULONG nTailFrom = nRecs > 2 * nProbe ? nRecs - nProbe + 1
                                                       : nProbe + 1;
               for( iP = nTailFrom; iP <= nRecs && nIdx < 10; iP++ )
                  aIdx[ nIdx++ ] = iP;
            }

            for( iP = 0; iP < nIdx; iP++ )
            {
               HB_BYTE   bFlag;
               HB_FOFFSET nOfs = ( HB_FOFFSET ) uiHdrLen +
                                 ( HB_FOFFSET ) ( aIdx[ iP ] - 1 ) *
                                 ( HB_FOFFSET ) uiRecLen;
               if( hb_fsReadAt( hFH, &bFlag, 1, nOfs ) != 1 )
                  continue;
               s_aesCtr( aKey, &bFlag, 1,
                         ( HB_FOFFSET ) ( ( HB_ULONGLONG ) (
                             HB_CDXEX_DBF_BASE + ( HB_FOFFSET ) aIdx[ iP ]
                           ) ^ ullSaltNonce ) );
               if( bFlag == ' ' || bFlag == '*' )
                  nValid++;
            }
            if( nValid == 0 )
               ERRMSG( "Invalid password" );
            else if( uiFldCnt > 0 && pFldDef && nRecs > 0 )
            {
               /* decrypt record 1 in full and validate every field by type */
               HB_BYTE * pRec = ( HB_BYTE * ) hb_xgrab( uiRecLen );
               if( hb_fsReadAt( hFH, pRec, uiRecLen,
                                ( HB_FOFFSET ) uiHdrLen ) == uiRecLen )
               {
                  HB_USHORT iFld;
                  HB_USHORT uiOfs = 1;   /* skip deletion flag */
                  s_aesCtr( aKey, pRec, uiRecLen,
                            ( HB_FOFFSET ) ( ( HB_ULONGLONG ) (
                                HB_CDXEX_DBF_BASE + ( HB_FOFFSET ) 1
                              ) ^ ullSaltNonce ) );
                  for( iFld = 0; iFld < uiFldCnt; iFld++ )
                  {
                     const HB_BYTE * pF = pFldDef + iFld * 32;
                     char  cType = ( char ) pF[ 11 ];
                     HB_BYTE bLen = pF[ 16 ];
                     if( uiOfs + bLen > uiRecLen )
                        break;
                     if( ! s_cdxexFieldLooksValid( cType, pRec + uiOfs, bLen ) )
                        ERRMSG( "crypto probe: record 1 has field bytes "
                                "inconsistent with declared type" );
                     uiOfs += bLen;
                  }
               }
               hb_xfree( pRec );
            }
         }
      }
   }

   hb_fsClose( hFH );

done:
   if( pFldDef )
      hb_xfree( pFldDef );

   hb_hashAddNew( pResult, hb_itemPutCConst( pTmp, "success" ),
                           hb_itemPutL(      hb_itemNew( NULL ), fOk ) );
   hb_hashAddNew( pResult, hb_itemPutCConst( pTmp, "level" ),
                           hb_itemPutNI(     hb_itemNew( NULL ), nLevel ) );
   hb_hashAddNew( pResult, hb_itemPutCConst( pTmp, "records" ),
                           hb_itemPutNL(     hb_itemNew( NULL ), nRecs ) );
   hb_hashAddNew( pResult, hb_itemPutCConst( pTmp, "errors" ),
                           hb_itemPutNI(     hb_itemNew( NULL ), nErr ) );
   hb_hashAddNew( pResult, hb_itemPutCConst( pTmp, "msgs" ), pMsgs );
   hb_itemRelease( pMsgs );
   hb_itemRelease( pTmp );
   hb_itemReturnRelease( pResult );

   #undef ERRMSG
}

/* Parse the memo block pointer stored in field uiFieldIdx (0-based) of the
 * plain DBF record at pRecBuf.  Supports the two on-disk layouts DBFFPT
 * accepts: 4-byte little-endian binary (FoxPro-ish) or 10-byte right-aligned
 * ASCII decimal (SIX/CLIP).  Returns 0 if the field is empty/malformed.    */
static HB_ULONG hb_cdxexMemoBlockNo( DBFAREAP pDbf, const HB_BYTE * pRecBuf,
                                     HB_USHORT uiFieldIdx )
{
   LPFIELD pField = pDbf->area.lpFields + uiFieldIdx;
   const HB_BYTE * pFieldBuf = pRecBuf + pDbf->pFieldOffset[ uiFieldIdx ];

   if( pField->uiLen == 4 )
      return HB_GET_LE_UINT32( pFieldBuf );

   if( pField->uiLen == 10 && pFieldBuf[ 0 ] != 0 )
   {
      HB_ULONG ulBlock = 0;
      int      k;
      for( k = 0; k < 10; k++ )
      {
         HB_BYTE b = pFieldBuf[ k ];
         if( b >= '0' && b <= '9' )
            ulBlock = ulBlock * 10 + ( HB_ULONG ) ( b - '0' );
         else if( b != ' ' || ulBlock )
            return 0;
      }
      return ulBlock;
   }
   return 0;
}

/* Walk every memo field of the record in pRecBuf and encrypt (fEncrypt=TRUE)
 * or decrypt (fEncrypt=FALSE) the payload of each FPTIT_TEXT memo block in
 * place on the FPT file.  Only TEXT blocks are touched because:
 *   - hb_cdxexPutValue rejects non-string memo values on encrypted tables,
 *     so there is no round-trip for FPT tagged types (date/array/numeric);
 *   - hb_cdxexGetValue only decrypts HB_IS_STRING results, so encrypting a
 *     non-TEXT payload would make it unreadable without re-decrypting here
 *     as well -- for v1 we leave non-TEXT blocks untouched.
 * The nonce formula is the same used by hb_cdxexPutValue/GetValue so a
 * table converted via CDXEX_EncryptTable reads identically to one populated
 * record-by-record via REPLACE.                                            */
static HB_BOOL hb_cdxexMemoCrypt( LPCDXEXAREA pEx, const HB_BYTE * pRecBuf,
                                   HB_ULONG ulRecNo, HB_BOOL fEncrypt )
{
   DBFAREAP pDbf = &pEx->cdxarea.dbfarea;
   HB_USHORT uiIdx;

   if( ! pDbf->pMemoFile || pDbf->ulMemoBlockSize == 0 )
      return HB_TRUE;

   for( uiIdx = 0; uiIdx < pEx->cdxarea.dbfarea.area.uiFieldCount; uiIdx++ )
   {
      LPFIELD pField = pEx->cdxarea.dbfarea.area.lpFields + uiIdx;
      HB_ULONG ulBlock;
      HB_FOFFSET fOffset;
      CDXEX_FPTBLOCK   fptBlock;
      HB_ULONG   ulType, ulSize;
      HB_BYTE *  pMemoBuf;
      HB_FOFFSET payloadOfs;
      HB_FOFFSET nNonce;

      if( pField->uiType != HB_FT_MEMO &&
          pField->uiType != HB_FT_IMAGE &&
          pField->uiType != HB_FT_BLOB &&
          pField->uiType != HB_FT_OLE )
         continue;

      ulBlock = hb_cdxexMemoBlockNo( pDbf, pRecBuf, uiIdx );
      if( ulBlock == 0 )
         continue;

      fOffset = ( HB_FOFFSET ) ulBlock * ( HB_FOFFSET ) pDbf->ulMemoBlockSize;
      if( hb_fileReadAt( pDbf->pMemoFile, &fptBlock,
                         sizeof( CDXEX_FPTBLOCK ), fOffset ) != sizeof( CDXEX_FPTBLOCK ) )
         return HB_FALSE;

      ulType = HB_GET_BE_UINT32( fptBlock.type );
      ulSize = HB_GET_BE_UINT32( fptBlock.size );
      if( ulType != CDXEX_FPTIT_TEXT || ulSize == 0 )
         continue;

      pMemoBuf   = ( HB_BYTE * ) hb_xgrab( ulSize );
      payloadOfs = fOffset + ( HB_FOFFSET ) sizeof( CDXEX_FPTBLOCK );
      nNonce     = HB_CDXEX_MEMO_BASE +
                   ( HB_FOFFSET ) ( ( HB_ULONGLONG ) ulRecNo << 16 ) +
                   ( HB_FOFFSET ) ( uiIdx + 1 );

      if( hb_fileReadAt( pDbf->pMemoFile, pMemoBuf, ulSize, payloadOfs ) !=
          ( HB_SIZE ) ulSize )
      { hb_xfree( pMemoBuf ); return HB_FALSE; }

      HB_CDXEX_HOOK_DBF_MEMO( pEx, pMemoBuf, ulSize, nNonce, fEncrypt );

      if( hb_fileWriteAt( pDbf->pMemoFile, pMemoBuf, ulSize, payloadOfs ) !=
          ( HB_SIZE ) ulSize )
      { hb_xfree( pMemoBuf ); return HB_FALSE; }

      hb_xfree( pMemoBuf );
   }
   return HB_TRUE;
}

/*
 * CDXEX_EncryptTable() → .T. on success
 *
 * Encrypts all DBF records of the currently selected table IN PLACE.
 * Requirements:
 *   - Table must be open EXCLUSIVE via DBFCDXEX
 *   - CDXEx_Setup() must have been called before the USE
 *   - Table must NOT already be encrypted
 *
 * Side effects:
 *   - All open CDX index files are CLOSED and DELETED from disk
 *   - Caller must rebuild indexes after this call
 *   - FPT text memo blocks are also re-encrypted in place (hb_cdxexMemoCrypt).
 *     Non-TEXT FPT blocks (tagged date/array/numeric) are left as-is since
 *     hb_cdxexPutValue rejects those on encrypted tables.
 */
HB_FUNC( CDXEX_ENCRYPTTABLE )
{
   LPCDXEXAREA  pEx;
   DBFAREAP     pDbf;
   HB_BYTE      hdr[ 32 ], * pBuf;
   HB_ULONG     i;
   HB_FOFFSET   nOfs;
   HB_BOOL      bOk = HB_FALSE;

   if( ! hb_cdxexCurArea( &pEx ) )
   {
      hb_errRT_BASE( EG_OPEN, 2001,
         "Work area is not open via DBFCDXEX", "CDXEX_EncryptTable", 0 );
      hb_retl( HB_FALSE );
      return;
   }
   pDbf = &pEx->cdxarea.dbfarea;

   if( ! pEx->fCryptoActive )
   {
      hb_errRT_BASE( EG_OPEN, 2002,
         "Call CDXEx_Setup() before USE to set the encryption key",
         "CDXEX_EncryptTable", 0 );
      hb_retl( HB_FALSE );
      return;
   }
   if( pDbf->fShared )
   {
      hb_errRT_BASE( EG_OPEN, 2003,
         "Table must be open EXCLUSIVE", "CDXEX_EncryptTable", 0 );
      hb_retl( HB_FALSE );
      return;
   }

   /* abort if already encrypted */
   if( hb_fileReadAt( pDbf->pDataFile, hdr, 32, 0 ) == 32 &&
       HB_CDXEX_HDR_HAS_MARK( hdr ) )
   {
      hb_retl( HB_FALSE );
      return;
   }

   /* close + delete CDX files (they must be rebuilt after encrypt) */
   hb_cdxexDropIndexes( ( AREAP ) pEx );

   /* flush any pending RDD write before touching the file directly */
   SELF_FLUSH( ( AREAP ) pEx );

   /* Generate fresh salt and re-derive key so ciphertext reflects the new
    * nonce.  Password must still be in pEx (retained since OPEN).         */
   if( pEx->szPendPass[ 0 ] == '\0' )
   {
      hb_errRT_BASE( EG_OPEN, 2004,
         "Password no longer available in session", "CDXEX_EncryptTable", 0 );
      hb_retl( HB_FALSE );
      return;
   }
   {
      HB_SIZE nSaltBytes = ( pEx->bFmtVer == HB_CDXEX_HDR_FMT_VER_V2 )
                           ? HB_CDXEX_HDR_SALT_LEN_V2
                           : HB_CDXEX_HDR_SALT_LEN;
      memset( pEx->aSalt, 0, HB_CDXEX_HDR_SALT_LEN );
      hb_cdxexGenRandom( pEx->aSalt, nSaltBytes );
   }
   if( ! hb_cdxexDeriveKey( pEx ) )
   {
      hb_errRT_BASE( EG_OPEN, 2005,
         "Key derivation failed (crypto primitive unavailable)",
         "CDXEX_EncryptTable", 0 );
      hb_retl( HB_FALSE );
      return;
   }

   /* encrypt each record in place using direct file I/O; while the DBF
    * record is still plaintext in pBuf, walk its memo fields and encrypt
    * the corresponding FPT text blocks on disk, then encrypt and write
    * the record itself.                                                   */
   pBuf = ( HB_BYTE * ) hb_xgrab( pDbf->uiRecordLen );
   bOk  = HB_TRUE;

   /* #DBFCDXEX 2.2 — turn fOnDiskEncrypted ON *before* the encrypt loop.
    * hb_cdxexDbfDataHook and HB_CDXEX_HOOK_DBF_MEMO short-circuit when the
    * flag is cleared, so running the loop with it still FALSE would leave
    * records and memo blocks cleartext on disk while hb_cdxexHdrMarker
    * still flipped the header bit on success — reopen then "decrypts"
    * plaintext and produces garbage (sample08 step 5, 1012).  Same
    * pattern as the PACK fix (2a598f0).  Rolled back on loop failure.   */
   pEx->fOnDiskEncrypted = HB_TRUE;

   for( i = 1; i <= pDbf->ulRecCount && bOk; i++ )
   {
      nOfs = ( HB_FOFFSET ) pDbf->uiHeaderLen +
             ( HB_FOFFSET ) ( i - 1 ) * ( HB_FOFFSET ) pDbf->uiRecordLen;

      if( hb_fileReadAt( pDbf->pDataFile, pBuf,
                         pDbf->uiRecordLen, nOfs ) != pDbf->uiRecordLen )
      { bOk = HB_FALSE; break; }

      if( ! hb_cdxexMemoCrypt( pEx, pBuf, i, HB_TRUE ) )
      { bOk = HB_FALSE; break; }

      HB_CDXEX_HOOK_DBF_REC( pEx, pBuf, pDbf->uiRecordLen,
                             HB_CDXEX_DBF_BASE + ( HB_FOFFSET ) i,
                             HB_TRUE );

      if( hb_fileWriteAt( pDbf->pDataFile, pBuf,
                          pDbf->uiRecordLen, nOfs ) != pDbf->uiRecordLen )
      { bOk = HB_FALSE; break; }
   }
   hb_xfree( pBuf );

   if( bOk )
   {
      hb_cdxexHdrMarker( pEx, HB_TRUE );
      hb_fileFlush( pDbf->pDataFile, HB_TRUE );
      if( pDbf->pMemoFile )
         hb_fileFlush( pDbf->pMemoFile, HB_TRUE );
      pDbf->fValidBuffer = HB_FALSE;
      /* fOnDiskEncrypted already TRUE (hoisted above) */
   }
   else
   {
      /* loop failed — roll back the hoisted flag */
      pEx->fOnDiskEncrypted = HB_FALSE;
   }
   hb_retl( bOk );
}

/*
 * CDXEX_DecryptTable() → .T. on success
 *
 * Decrypts all DBF records of the currently selected table IN PLACE.
 * Requirements: same as CDXEX_EncryptTable — open EXCLUSIVE via DBFCDXEX.
 *
 * After success:
 *   - Data on disk is plaintext
 *   - All CDX files are CLOSED and DELETED (caller must reindex)
 *   - The work area crypto is deactivated (reads/writes are plain)
 *   - To continue working with the table, close and reopen via DBFCDX
 */
HB_FUNC( CDXEX_DECRYPTTABLE )
{
   LPCDXEXAREA  pEx;
   DBFAREAP     pDbf;
   HB_BYTE      hdr[ 32 ], * pBuf;
   HB_ULONG     i;
   HB_FOFFSET   nOfs;
   HB_BOOL      bOk = HB_FALSE;

   if( ! hb_cdxexCurArea( &pEx ) )
   {
      hb_errRT_BASE( EG_OPEN, 2001,
         "Work area is not open via DBFCDXEX", "CDXEX_DecryptTable", 0 );
      hb_retl( HB_FALSE );
      return;
   }
   pDbf = &pEx->cdxarea.dbfarea;

   if( ! pEx->fCryptoActive )
   {
      hb_errRT_BASE( EG_OPEN, 2002,
         "Call CDXEx_Setup() before USE to set the decryption key",
         "CDXEX_DecryptTable", 0 );
      hb_retl( HB_FALSE );
      return;
   }
   if( pDbf->fShared )
   {
      hb_errRT_BASE( EG_OPEN, 2003,
         "Table must be open EXCLUSIVE", "CDXEX_DecryptTable", 0 );
      hb_retl( HB_FALSE );
      return;
   }

   /* abort if not encrypted */
   if( hb_fileReadAt( pDbf->pDataFile, hdr, 32, 0 ) != 32 ||
       ! HB_CDXEX_HDR_HAS_MARK( hdr ) )
   {
      hb_retl( HB_FALSE );
      return;
   }

   hb_cdxexDropIndexes( ( AREAP ) pEx );
   SELF_FLUSH( ( AREAP ) pEx );

   pBuf = ( HB_BYTE * ) hb_xgrab( pDbf->uiRecordLen );
   bOk  = HB_TRUE;

   for( i = 1; i <= pDbf->ulRecCount && bOk; i++ )
   {
      nOfs = ( HB_FOFFSET ) pDbf->uiHeaderLen +
             ( HB_FOFFSET ) ( i - 1 ) * ( HB_FOFFSET ) pDbf->uiRecordLen;

      if( hb_fileReadAt( pDbf->pDataFile, pBuf,
                         pDbf->uiRecordLen, nOfs ) != pDbf->uiRecordLen )
      { bOk = HB_FALSE; break; }

      HB_CDXEX_HOOK_DBF_REC( pEx, pBuf, pDbf->uiRecordLen,
                             HB_CDXEX_DBF_BASE + ( HB_FOFFSET ) i,
                             HB_FALSE );

      /* record is now plaintext: parse memo pointers and decrypt FPT      */
      if( ! hb_cdxexMemoCrypt( pEx, pBuf, i, HB_FALSE ) )
      { bOk = HB_FALSE; break; }

      if( hb_fileWriteAt( pDbf->pDataFile, pBuf,
                          pDbf->uiRecordLen, nOfs ) != pDbf->uiRecordLen )
      { bOk = HB_FALSE; break; }
   }
   hb_xfree( pBuf );

   if( bOk )
   {
      hb_cdxexHdrMarker( pEx, HB_FALSE );
      hb_fileFlush( pDbf->pDataFile, HB_TRUE );
      if( pDbf->pMemoFile )
         hb_fileFlush( pDbf->pMemoFile, HB_TRUE );
      pDbf->fValidBuffer    = HB_FALSE;
      pEx->fCryptoActive    = HB_FALSE;
      pEx->fOnDiskEncrypted = HB_FALSE;
      memset( pEx->aSalt, 0, sizeof( pEx->aSalt ) );
      pEx->ullSaltNonce = 0;
   }
   hb_retl( bOk );
}

/*
 * CDXEX_Info() → cString
 *
 * Returns a one-line summary of the current work area's encryption state.
 * Useful for debugging and diagnostics.
 */
/* CDXEX_Version() -> "2.2"  (DBFCDXEX library version, HB_CDXEX_VERSION). */
HB_FUNC( CDXEX_VERSION )
{
   hb_retc_const( HB_CDXEX_VERSION );
}

/* Sort-temp retention hook (test-only; off by default).  State is
 * forward-declared near the top of this TU because dbfcdx1.c (included
 * inline) references it inside hb_cdxSortWritePage / hb_cdxSortFree.      */
HB_FUNC( CDXEX_SORTKEEPTMP )
{
   if( HB_ISLOG( 1 ) )
   {
      s_cdxexSortKeepTmp = hb_parl( 1 );
      if( ! s_cdxexSortKeepTmp )
         s_cdxexSortLastTmp[ 0 ] = '\0';
   }
   hb_retl( s_cdxexSortKeepTmp );
}

HB_FUNC( CDXEX_SORTLASTTMP )
{
   hb_retc( s_cdxexSortLastTmp );
}

HB_FUNC( CDXEX_INFO )
{
   LPCDXEXAREA  pEx;
   DBFAREAP     pDbf;
   HB_BYTE      hdr[ 32 ];
   HB_BOOL      bMarked = HB_FALSE;
   char         buf[ 256 ];

   if( ! hb_cdxexCurArea( &pEx ) )
   {
      AREAP pArea = ( AREAP ) hb_rddGetCurrentWorkAreaPointer();
      {
         LPRDDNODE pNode = pArea ? hb_rddGetNode( pArea->rddID ) : NULL;
         hb_snprintf( buf, sizeof( buf ), "RDD: %s | Version: %s | No DBFCDXEX area selected",
                      pNode ? pNode->szName : "(none)", HB_CDXEX_VERSION );
      }
      hb_retc( buf );
      return;
   }
   pDbf = &pEx->cdxarea.dbfarea;

   if( pDbf->pDataFile &&
       hb_fileReadAt( pDbf->pDataFile, hdr, 32, 0 ) == 32 )
      bMarked = ( HB_CDXEX_HDR_HAS_MARK( hdr ) );

   hb_snprintf( buf, sizeof( buf ),
                "DBFCDXEX | Version: %s | Engine: %-8s | KeyActive: %s | OnDisk: %s | Records: %lu | Mode: %s",
                HB_CDXEX_VERSION,
                pEx->pEngine ? pEx->pEngine->szName : "(none)",
                pEx->fCryptoActive ? "YES" : "NO",
                bMarked ? "ENCRYPTED" : "PLAIN",
                ( unsigned long ) pDbf->ulRecCount,
                pDbf->fShared ? "SHARED" : "EXCLUSIVE" );
   hb_retc( buf );
}

/*
 * CDXEx_OrdCreateNoCase( cBag, cTag, cExpr [, lUnique] ) -> lOk
 *
 * Public NOCASE index create.  SELF_ORDCREATE does not expose a NOCASE
 * flag -- Harbour's standard INDEX command has no NOCASE clause -- so
 * DBFCDXEX routes it through the per-area fPackNoCaseHint, the same
 * mechanism used by PACK to preserve IgnoreCase across a rebuild
 * (#DBFCDXEX 2.2 paso 8).
 *
 * Only valid on the current DBFCDXEX work area; returns .F. otherwise.
 */
HB_FUNC( CDXEX_ORDCREATENOCASE )
{
   LPCDXEXAREA  pEx;
   const char * szBag  = hb_parc( 1 );
   const char * szTag  = hb_parc( 2 );
   PHB_ITEM     pExpr  = hb_param( 3, HB_IT_STRING );

   if( ! hb_cdxexCurArea( &pEx ) ||
       ( ( szBag == NULL || *szBag == '\0' ) &&
         ( szTag == NULL || *szTag == '\0' ) ) ||
       pExpr == NULL )
   {
      hb_retl( HB_FALSE );
      return;
   }

   {
      AREAP             pArea = ( AREAP ) pEx;
      DBORDERCREATEINFO oci;
      HB_ERRCODE        err;

      memset( &oci, 0, sizeof( oci ) );
      oci.lpdbOrdCondInfo = pArea->lpdbOrdCondInfo;
      oci.abBagName       = szBag;
      oci.atomBagName     = szTag;
      oci.fUnique         = HB_ISLOG( 4 ) ? ( HB_BOOL ) hb_parl( 4 )
                                           : hb_setGetUnique();
      oci.abExpr          = pExpr;
      oci.itmCobExpr      = NULL;

      pEx->fPackNoCaseHint = HB_TRUE;
      err = SELF_ORDCREATE( pArea, &oci );
      pEx->fPackNoCaseHint = HB_FALSE;

      hb_retl( err == HB_SUCCESS );
   }
}
