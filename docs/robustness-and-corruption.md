# Robustness and corruption - DBFCDXEX v1.0

What happens when a DBFCDXEX table file (.dbf / .fpt / .cdx) is altered,
by accident or on purpose, and what the application can rely on.

## Basic principle: AES-CTR locality

The engine encrypts with AES-256-CTR: an XOR with a deterministic
keystream derived from (key, nonce). This means:

- A byte-flip on disk affects exactly one byte of plaintext once
  decrypted.
- There is no diffusion: corruption never spreads beyond the touched
  byte.

This property is shared by the DBF, the FPT and the CDX (all three
layers use CTR with independent nonces).

## Impact map by touched zone

| Touched zone                                        | Effect                                                                                  |
|-----------------------------------------------------|-----------------------------------------------------------------------------------------|
| DBF record payload (offset >= header length)        | Only that record comes out garbled. The rest is intact.                                 |
| `FPTIT_TEXT` memo block payload                     | Only that memo. The FPT block and the other memos are intact.                           |
| CDX page                                            | Only the keys on that page. Fixed with `REINDEX`.                                       |
| **Salt (offsets 0x0C..0x15, 10 bytes of the DBF)**  | **Catastrophic.** The derived key changes and the whole DBF/FPT comes out garbled.      |
| **Marker bit 0x02 at offset 0x16 of the DBF**       | The RDD believes the table is plain and reads ciphertext as clear: garbage, recoverable.|
| DBF header fields (record length, header length...) | Catastrophic, exactly as in any plain DBF. Not encryption-specific.                     |
| FPT header (first 512 B)                            | Memos may become orphaned (nextBlock, blockSize). Data intact but unreachable.          |

The .cdx can always be rebuilt from the DBF, so index damage is not
data corruption.

## Design limitations of v1.0

### 1. No MAC: tampering is undetectable

The ciphertext carries no authentication. An attacker can modify bytes
and the application will read modified plaintext without noticing. This
is not table corruption; it is a security limitation: integrity is not
guaranteed. A deliberate decision to stay ADS-like (classic ADS has no
MAC either).

### 2. Wrong password

- Tables carrying the v1.0 marker reject a wrong password at open with
  error 2009, ADS-like (see `samples/sample07.prg`).
- Tables without the marker (created by pre-release versions) cannot
  verify the password: they open and return garbage. A `REPLACE` in
  that state produces permanently corrupted ciphertext once reopened
  with the right password.
- On an empty table the password cannot be verified;
  `CDXEX_Check( table, 2, password )` reports this as a note, not an
  error.
- Practical defense: keep the password safe in the application and use
  `CDXEX_IsTableEncrypted()` / `CDXEX_Check()` to diagnose.

### 3. Nonce reuse on rewrites

- Rewriting the same record with the same key+salt reuses the
  keystream.
- An attacker who sees two versions can XOR them and extract the
  differences between plaintexts (not the whole plaintexts).
- It does not corrupt the table; it is a theoretical leak. A fix
  (per-write version counter or random nonce) would require a format
  change.

### 4. Crash during CDXEX_EncryptTable / CDXEX_DecryptTable

- The conversion is not transactional. If the process dies with half
  the records converted, the table is left mixed (cipher + plain) and
  unrecoverable without external knowledge of the failure point.
- Mitigation: the operation requires EXCLUSIVE mode, and you should
  back up the .dbf + .fpt before converting.
- PACK, by contrast, is protected: a `.pack.lock` sidecar marks an
  in-progress PACK and the next open raises error 2016, so a backup
  can be restored instead of reading half-packed data.

## Editing with a hex editor

If someone opens the .dbf with a hex editor and changes a byte in the
middle of a record:

- That byte decrypts to garbage. One single byte.
- The rest of the file is intact.
- Harbour does not detect it; no RDD does. The table is exactly as
  "robust" as a plain DBF.

So: hex editing inside a record is as safe as in a plain DBF, but fatal
if it touches the salt or the first 32 bytes of the DBF header.

## Practical guarantees

Assuming the password is correct and no external tool has touched the
first 32 bytes of the DBF:

- A corrupted write to a record affects only that record.
- A corrupted write to a memo affects only that memo.
- A corrupted .cdx is recoverable with `REINDEX`.
- Defensive validations (PACK, COPY TO, empty password, non-existent
  driver, non-string memos) either work or raise an error; they cannot
  leave the table in a silently corrupted state.

## Rule of thumb

> **Never edit the first 32 bytes of a DBFCDXEX .dbf manually.**
> In particular bytes 0x0C..0x15 (salt) and offset 0x16 (encrypted
> marker). Any other external edit is as risky as in a plain DBF:
> it affects locally and does not spread.

## Possible future directions

- Transactional Encrypt/DecryptTable (copy + atomic rename, or WAL).
- Encrypted canary in the header to catch wrong passwords even on
  unmarked tables.
- Per-record / per-memo / per-page MAC (breaks the on-disk format).
- Per-write nonce (record version counter or random).

## References

- `samples/sample07.prg` - wrong password rejected at open (2009).
- `docs/dbfcdx1-maintenance.md` - the bundled dbfcdx1.c copy and its
  refresh procedure.
