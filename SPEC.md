# Whisper-1 Specification

```text
Title:        Whisper-1: SIV-style nonce-misuse-resistant
              ChaCha20-Poly1305 with an echo-masked tag
Status:       Research toy. Not a standard. Not reviewed.
Version:      whisper/v1 (as fixed by CONTRACT.md)
```

> **⚠️ research toy — do not use in production; novel crypto is guilty
> until proven innocent.**

This document specifies Whisper-1 exactly as fixed by `CONTRACT.md`.
It is written in an RFC-like style for precision only. Whisper-1 is
**not** an IETF standard, has not been through public cryptanalysis,
has no security proof, and must not be used to protect real data.
Where this document and `CONTRACT.md` appear to differ, that is a bug
to be reported and resolved explicitly, not silently papered over.

Companion document: [`docs/CRYPTANALYSIS.md`](docs/CRYPTANALYSIS.md),
which attacks this design and records its known leakage and open
questions. Read it before drawing any conclusion from this spec.

## Abstract

Whisper-1 is an authenticated-encryption construction composed from
standard primitives — ChaCha20 and Poly1305 [RFC8439] and
HMAC-SHA256 [RFC2104] — with two twists:

1. **SIV-style nonce-misuse resistance.** A 128-bit synthetic IV
   (SIV) is derived, under a domain-separated subkey, from the key,
   nonce, associated data, and plaintext. The per-message encryption
   key and the ChaCha20 nonce are both derived from that SIV, so
   repeating a nonce with a different plaintext or different
   associated data does not reuse a keystream (unlike raw
   ChaCha20-Poly1305 or AES-GCM under key+nonce reuse). Identical
   `(key, nonce, associated data, plaintext)` tuples encrypt
   deterministically; that equality leakage is inherent and is
   documented, not hidden.
2. **Echo-masked tag.** The Poly1305 tag is XOR-masked with a
   128-bit HMAC "echo" bound to the SIV, nonce, and associated data,
   and decryption additionally recomputes the SIV from the recovered
   plaintext. Two authentication checks must both pass before any
   plaintext is released.

The construction is inspired by synthetic-IV designs such as AES-SIV
[RFC5297] and by the deterministic / misuse-resistant AEAD
literature. It is **not** AES-SIV, is not equivalent to any analysed
construction, and inherits no security proof from them. See
Section 10 and `docs/CRYPTANALYSIS.md`.

## 1. Status and scope

- This is a research and teaching example from the Crazy Concepts
  "Future Stack" series: design a primitive honestly, then attack it.
- The reference implementation is Python standard library only.
  Pure Python is slow and is not constant-time (Section 10.6); it is
  a specification-executable artefact, not a production library.
- GeltraxGT only. Nothing in this project is published under any
  other account.
- Out of scope: key generation, key storage, key rotation, nonce
  generation policy beyond the requirements in Section 3.2, transport
  framing, streaming/chunked encryption, replay protection, forward
  secrecy, and multi-party/group semantics. Section 10 explains why
  each of those matters and why Whisper-1 does not provide it.

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this
document describe what an implementation has to do to be
interoperable with, and no weaker than, the reference construction.
They do not imply that following them makes the result safe for
production use. It does not.

## 2. Terminology and notation

| Term | Meaning |
|---|---|
| AEAD | Authenticated encryption with associated data. |
| AD | Associated data: authenticated, not encrypted. |
| SIV | Synthetic IV: here, a 128-bit value derived from key, nonce, AD, and plaintext. |
| PT | Plaintext. |
| CT | Ciphertext body (same length as PT; excludes SIV and tag). |
| Blob | The complete Whisper-1 output: `SIV \|\| CT \|\| tag`. |
| Echo | The 128-bit HMAC mask XORed into the Poly1305 tag. |
| MRAE | Misuse-resistant authenticated encryption. |
| DAE | Deterministic authenticated encryption. |

Notation:

- `||` is byte-string concatenation.
- `XOR` is bitwise exclusive-or of equal-length byte strings.
- `len(X)` is the length of `X` in bytes.
- `u64le(n)` is `n` encoded as an unsigned 64-bit little-endian
  integer (8 bytes).
- `HMAC-SHA256(K, M)` is HMAC [RFC2104] instantiated with SHA-256
  [FIPS180-4], key `K`, message `M`. Its output is 32 bytes.
- `HMAC-SHA256(K, M)[0:16]` is the first 16 bytes of that output.
- `pad16(X)` is `(-len(X)) mod 16` zero bytes — the padding needed
  to round `len(X)` up to a multiple of 16. If `len(X)` is
  already a multiple of 16 (including zero), `pad16(X)` is empty.
- String literals such as `"whisper/v1/siv"` are ASCII bytes with
  no terminator and no length prefix.
- All lengths, counters, and encodings not otherwise stated follow
  the primitive specifications: ChaCha20 and Poly1305 as in
  [RFC8439].

## 3. Parameters

| Parameter | Length | Notes |
|---|---|---|
| Key `K` | 32 bytes | Secret. See Section 3.1. |
| Nonce | 16 bytes | Public. Caller-supplied. See Section 3.2. |
| SIV | 16 bytes | Transmitted as the first 16 bytes of the blob. |
| Tag | 16 bytes | Transmitted as the last 16 bytes of the blob. |
| AD | Arbitrary (may be empty) | Authenticated, not encrypted, not stored in the blob. |
| PT / CT | Arbitrary (may be empty), subject to Section 3.3 | `len(CT) = len(PT)`. |
| Blob | `32 + len(PT)` bytes | `SIV \|\| CT \|\| tag`. Fixed 32-byte overhead. |

Public constants in the reference API:

```python
KEY_LEN = 32; NONCE_LEN = 16; SIV_LEN = 16; TAG_LEN = 16
```

### 3.1 Key

The key MUST be 32 bytes of secret, uniformly random material (or
output of a properly designed KDF with equivalent strength; key
derivation from passwords is out of scope and a low-entropy key
voids every statement in this document). The same key MUST NOT be
used with any other algorithm or protocol. Whisper-1 has no key
identifier, version field, or rotation mechanism in the blob; see
Section 10.8.

### 3.2 Nonce

The nonce is 16 bytes, supplied by the caller, and is **not**
included in the blob; the caller transmits or stores it alongside
the blob, as with other AEADs, and MUST supply the identical nonce
to decryption. The nonce is not secret, but it is authenticated:
decrypting with a different nonce fails (Section 7).

Callers SHOULD still use a unique nonce per message under a given
key (for example a counter, or 16 random bytes). Nonce-misuse
resistance is a safety net for when that discipline fails, not a
licence to reuse nonces deliberately: reuse under Whisper-1 still
leaks equality of `(AD, PT)` pairs (Section 10.1) and concentrates
messages into the SIV birthday bound (Section 10.2).

### 3.3 Message-length limits

- `len(AD)` and `len(PT)` MUST each be less than `2^64` so that the
  `u64le` length encodings are defined. Practical limits are far
  lower.
- ChaCha20 encryption uses 32-bit block counters starting at 1
  (counter 0 is reserved for the Poly1305 key, Section 6). An
  implementation MUST NOT allow the counter to wrap: plaintexts
  longer than `(2^32 - 1) * 64` bytes MUST be rejected rather than
  encrypted with a wrapped, reused keystream. Whisper-1 is a
  whole-message construction; large or streaming data needs a
  chunked design, which this is not.

## 4. Primitives

Whisper-1 uses exactly three primitives, each as standardised:

1. **HMAC-SHA256** [RFC2104] [FIPS180-4] — for the key schedule,
   SIV derivation, per-message key derivation, and the echo mask.
2. **ChaCha20** [RFC8439] — 256-bit key, 96-bit nonce, 32-bit
   counter. Used both to derive the one-time Poly1305 key (block
   counter 0) and to encrypt (counters 1, 2, ...), mirroring the
   AEAD construction pattern of [RFC8439] Section 2.8 but with a
   per-message key and SIV-derived nonce.
3. **Poly1305** [RFC8439] — one-time authenticator with a 32-byte
   one-time key, producing a 16-byte tag over the input format of
   Section 6, step 6.

No other primitive, hash, or encoding is involved. In particular
there is no additional KDF, no salt, and no context string beyond
the domain-separation labels of Sections 5 and 6.

## 5. Key schedule

Three independent-purpose subkeys are derived from the master key
`K` by domain-separated HMAC-SHA256:

```text
K_siv  = HMAC-SHA256(K, "whisper/v1/siv")
K_enc  = HMAC-SHA256(K, "whisper/v1/enc")
K_echo = HMAC-SHA256(K, "whisper/v1/echo")
```

Each subkey is the full 32-byte HMAC output. `K_siv` and `K_echo`
are used only as HMAC keys. `K_enc` is used only as an HMAC key to
derive per-message ChaCha20 keys (Section 6, step 2); it is never
used directly as a ChaCha20 key.

The labels are distinct and versioned (`whisper/v1/...`), so the
three subkeys are separated from each other and from any other use
of `K` that does not use these exact labels — which is one more
reason `K` MUST NOT be shared with other protocols (Section 3.1).
All three subkeys are deterministic functions of `K`: compromise of
`K` compromises everything, and the subkeys provide compartment
separation only against partial-leakage scenarios analysed in
`docs/CRYPTANALYSIS.md`, not independent security.

## 6. Encryption

Inputs: key `K` (32 bytes), nonce (16 bytes), plaintext `PT`,
associated data `AD` (default empty). Output: blob
`SIV || CT || tag`.

```text
1. SIV   = HMAC-SHA256(K_siv,
             "siv" || nonce || u64le(len(AD)) || AD
                   || u64le(len(PT)) || PT)[0:16]

2. Km    = HMAC-SHA256(K_enc, "msg" || SIV || nonce)

3. poly_key = ChaCha20-block(key=Km, nonce12=SIV[0:12],
                             counter=0)[0:32]

4. CT    = PT XOR ChaCha20-keystream(key=Km, nonce12=SIV[0:12],
                                     counter=1, 2, ...)

5. (keystream truncated to len(PT); empty PT gives empty CT)

6. poly_input = AD || pad16(AD) || CT || pad16(CT)
                || u64le(len(AD)) || u64le(len(CT))

7. echo  = HMAC-SHA256(K_echo,
             "echo" || SIV || nonce || u64le(len(AD)) || AD)[0:16]

8. tag   = Poly1305(poly_key, poly_input) XOR echo

9. blob  = SIV || CT || tag
```

Notes on the exact construction:

- **Length-prefixed SIV input.** AD and PT are each preceded by
  their `u64le` length, and the nonce is fixed-length, so the SIV
  input encoding is unambiguous: no two distinct
  `(nonce, AD, PT)` tuples encode to the same byte string.
- **Full SIV in `Km`, truncated SIV as ChaCha nonce.** `Km` binds
  the full 16-byte SIV and the nonce. Only `SIV[0:12]` fits the
  ChaCha20 96-bit nonce; the remaining 4 SIV bytes still affect
  encryption through `Km`, authentication through the echo and the
  SIV recomputation check, and are transmitted in the blob.
- **Per-message key and nonce.** Both the ChaCha20 key (`Km`) and
  nonce (`SIV[0:12]`) are functions of the SIV, hence of
  `(K, nonce, AD, PT)`. Repeating a nonce with different AD or PT
  changes the SIV (with overwhelming probability; Section 10.2),
  hence changes `Km` and the keystream. This is the entire
  nonce-misuse-resistance mechanism.
- **`poly_input` format** is exactly the MAC input format of the
  ChaCha20-Poly1305 AEAD in [RFC8439] Section 2.8.1, including the
  length block. It binds AD, CT, and both lengths.
- **Echo input.** The echo binds SIV, nonce, and AD (length-
  prefixed). It does not directly bind CT or PT; PT is bound
  indirectly through the SIV. Whether the echo earns its complexity
  is questioned in `docs/CRYPTANALYSIS.md`.
- **Determinism.** Encryption is a deterministic function of
  `(K, nonce, AD, PT)`. There is no randomness, no IV generation,
  and no state. Identical inputs give identical blobs.
- **Overhead and length.** The blob is exactly `len(PT) + 32`
  bytes. Plaintext length is leaked exactly (Section 10.3).

### 6.1 Worked structure (sizes only)

For `len(PT) = n`, the blob layout is:

```text
offset 0        16              16+n            32+n
       |  SIV   |      CT       |     tag       |
       | 16 B   |     n B       |     16 B      |
```

The nonce (16 bytes) and AD travel outside the blob, under the
caller's framing.

## 7. Decryption

Inputs: key `K` (32 bytes), nonce (16 bytes), blob, associated data
`AD` (default empty; MUST be byte-identical to the AD used at
encryption). Output: plaintext `PT`, or failure.

```text
1. If len(blob) < 32: fail.
   Parse SIV = blob[0:16], tag = blob[len(blob)-16:],
   CT = blob[16:len(blob)-16].

2. Derive K_siv, K_enc, K_echo (Section 5).
   Km       = HMAC-SHA256(K_enc, "msg" || SIV || nonce)
   poly_key = ChaCha20-block(Km, SIV[0:12], counter=0)[0:32]
   echo     = HMAC-SHA256(K_echo,
                "echo" || SIV || nonce
                       || u64le(len(AD)) || AD)[0:16]

3. Recompute poly_input from AD and CT (Section 6, step 6) and
   expected_tag = Poly1305(poly_key, poly_input) XOR echo.
   Compare expected_tag with tag in constant time.
   If unequal: fail.

4. Decrypt: PT = CT XOR ChaCha20-keystream(Km, SIV[0:12],
   counter=1, 2, ...), truncated to len(CT).

5. Recompute SIV' from (K_siv, nonce, AD, PT) exactly as in
   Section 6, step 1. Compare SIV' with SIV in constant time.
   If unequal: fail.

6. Only now release PT.
```

Requirements:

- **Both checks MUST pass.** The tag check (step 3) and the SIV
  recomputation check (step 5) are independent gates. Neither is
  optional, and an implementation MUST NOT release, log, or act on
  the step-4 plaintext before step 5 passes.
- **Single failure mode.** Every authentication failure — short
  blob, tag mismatch, SIV mismatch, wrong key, wrong nonce, wrong
  AD, any flipped bit in SIV/CT/tag — MUST surface as the same
  error (`InvalidTag` in the reference API) with no plaintext
  returned. Implementations MUST NOT distinguish *which* check
  failed in their external behaviour. (Pure Python cannot fully
  hide this distinction from a timing observer; Section 10.6.)
- **Programmer errors are distinct.** A key that is not 32 bytes
  or a nonce that is not 16 bytes is a caller bug, not an
  authentication failure, and raises `ValueError` in the reference
  API, in both encryption and decryption.
- **Constant-time comparison.** Tag and SIV comparisons MUST use a
  constant-time equality check (`hmac.compare_digest` in the
  reference implementation), never `==` on secret-derived values.
- **No partial plaintext.** There is no streaming or incremental
  release. Truncated, extended, or reordered blobs fail as a whole.

### 7.1 Public API (reference implementation)

```python
encrypt(key: bytes, nonce: bytes, plaintext: bytes,
        associated_data: bytes = b"") -> bytes          # blob
decrypt(key: bytes, nonce: bytes, blob: bytes,
        associated_data: bytes = b"") -> bytes          # plaintext
class InvalidTag(Exception)
KEY_LEN = 32; NONCE_LEN = 16; SIV_LEN = 16; TAG_LEN = 16
```

## 8. Wire format

```text
blob = SIV (16) || CT (len(PT)) || tag (16)
```

There is no header, magic number, version field, key identifier,
nonce, or AD inside the blob. Consequences, all deliberate and all
documented as limitations in Section 10:

- A receiver cannot tell from the blob alone which key, nonce, AD,
  algorithm version, or context it belongs to; framing and metadata
  are entirely the caller's responsibility, and getting them wrong
  yields `InvalidTag`, not a diagnostic.
- There is no in-band algorithm agility. A future Whisper-2 would
  need external versioning or a new blob format; the `whisper/v1`
  domain labels ensure its subkeys would differ even under the same
  master key, but blobs would not be self-describing.
- Appending, truncating, or splicing bytes produces a different
  `(SIV, CT, tag)` parse that fails authentication (Section 7);
  there is no malleable length field to abuse, because there is no
  length field at all.

## 9. Test vectors

Interoperability is defined by this specification plus the generated
vector file:

- **`vectors.json`** (repository root, generated by
  `scripts/gen_vectors.py` from the Slice A core) contains at
  least six cases, each recording key, nonce, AD, PT, and blob in
  hex, covering at minimum: empty PT, empty AD, a long PT
  (more than 64 bytes, i.e. more than one ChaCha20 block), and a
  Unicode PT (UTF-8 encoded before encryption; Whisper-1 itself
  operates on bytes only).
- An implementation claiming Whisper-1 compatibility MUST reproduce
  every `vectors.json` blob byte-for-byte from its
  `(key, nonce, AD, PT)`, and MUST decrypt every blob back to its
  PT under the recorded nonce and AD, and MUST reject each blob
  under a wrong key, nonce, or AD.
- The ChaCha20 and Poly1305 primitives MUST additionally be
  validated against the test vectors in [RFC8439] (Appendices A.1–
  A.5), so that a primitive bug cannot hide inside a
  self-consistent but nonstandard Whisper-1.
- `vectors.json` is produced by the core implementation slice; on a
  branch where the core has not yet merged, the file may be absent.
  Its absence does not change this specification: the construction
  in Sections 5–7 is normative, and any vector that disagrees with
  it indicates a bug in the vector generation or the core, to be
  investigated rather than accommodated.
- Test vectors prove interoperability with one implementation.
  They prove nothing about security.

The misuse and tamper behaviour specified in Sections 6–7 is
exercised by `tests/test_misuse.py` and demonstrated by
`experiments/misuse.py` (nonce reuse: Whisper-1 versus raw
ChaCha20-Poly1305-style key+nonce reuse; tamper sweep over SIV, CT,
tag, and AD). Those tests skip with a clear reason on branches
where the core has not yet merged, and MUST run unskipped at
integration.

## 10. Security considerations

> **⚠️ research toy — do not use in production; novel crypto is
> guilty until proven innocent.**

This section summarises; `docs/CRYPTANALYSIS.md` is the full,
adversarial treatment. Nothing here is a security claim or proof.

### 10.1 Intended property and its boundary

The design goal is narrow: if a nonce repeats under the same key
with different AD or PT, the keystream and Poly1305 one-time key
must not repeat with it, so the catastrophic
`CT1 XOR CT2 = PT1 XOR PT2` leak of raw ChaCha20-Poly1305 / AES-GCM
nonce reuse does not occur, and forgery still requires defeating a
128-bit tag and a 128-bit SIV check. `experiments/misuse.py`
demonstrates exactly this contrast.

The boundary is equally explicit: Whisper-1 is deterministic in
`(K, nonce, AD, PT)`. Repeating the whole tuple repeats the blob.
Under a reused nonce, an observer learns precisely which messages
have identical `(AD, PT)` — equality leakage — with the dictionary /
confirmation risks analysed in the cryptanalysis document. Unique
nonces (Section 3.2) avoid even that; misuse resistance only
degrades the failure mode, it does not erase it.

### 10.2 SIV collisions and the birthday bound

The SIV is 128 bits. Among `q` messages encrypted under the same
key **and** nonce with distinct `(AD, PT)`, an SIV collision becomes
likely around `q ≈ 2^64` (birthday bound; probability roughly
`q^2 / 2^129`). A colliding pair reuses `Km`, the ChaCha20 nonce,
and the Poly1305 one-time key: keystream XOR leakage and Poly1305
one-time-key reuse return for that pair. This is the standard
128-bit SIV trade-off (compare AES-SIV [RFC5297]), and it caps how
many messages may ever share a key+nonce. See the cryptanalysis
document for the table and for why collisions across different
nonces or keys are far less harmful.

### 10.3 Length leakage

`len(blob) = len(PT) + 32`. Plaintext length is leaked exactly;
AD length is leaked to anyone who can see the AD framing. There is
no padding. Do not compress secret data together with
attacker-controlled data before encryption.

### 10.4 Authentication strength — no free multiplication

The tag is 128 bits and the SIV is 128 bits, but forgery resistance
is **not** thereby 256 bits: the two checks are correlated through
the construction, and no analysis in this project establishes a
combined bound. Treat per-attempt forgery resistance as at most
128-bit-class, rate-limit decryption oracles in any system that
exposes one, and see the cryptanalysis document's discussion of the
echo mask's questioned marginal value.

### 10.5 Key commitment, forward secrecy, replay, multi-user

- **Key commitment** is not a stated goal and is not proven. The
  SIV and echo bind nonce/AD/PT strongly by construction, but no
  committing-AEAD game (in the sense of the partitioning-oracle
  literature) has been analysed for Whisper-1.
- **No forward secrecy.** Compromise of `K` decrypts every past and
  future blob under `K`. There is no ratcheting or ephemeral key
  agreement.
- **No replay or freshness protection.** A valid blob decrypts
  validly forever. Sequence numbers, expiry, and context binding
  must be supplied by the caller, conventionally via AD — and AD
  canonicalisation is then security-critical and entirely the
  caller's problem.
- **No sender authentication or multi-user semantics.** Anyone
  holding `K` can decrypt and forge. A shared group key means
  shared everything, including cross-user equality leakage under a
  shared nonce discipline. Distinct keys per user/context are
  necessary in any real system; Whisper-1 cannot enforce them.

### 10.6 Side channels and the pure-Python reference

The reference implementation is pure Python: big-integer arithmetic,
list indexing, allocation, and interpreter behaviour are not
constant-time, secrets live in immutable `bytes` objects that
cannot be reliably zeroised, and the tag-check-then-SIV-check order
is in principle timing-distinguishable even though both failures
raise the same exception. `hmac.compare_digest` is used for the two
comparisons, which is necessary and nowhere near sufficient. A
production design would need an audited, constant-time native
implementation and side-channel evaluation. This project has
neither, by design, and says so.

### 10.7 What to use instead

For real data, use an established, audited AEAD from a maintained
library — ChaCha20-Poly1305 [RFC8439] or AES-GCM with disciplined
unique nonces, or a standardised misuse-resistant construction such
as AES-SIV [RFC5297] or AES-GCM-SIV [RFC8452] when nonce reuse is a
realistic failure mode. Whisper-1 exists to be studied and attacked,
not deployed.

### 10.8 Key management and rotation gaps

No key IDs, no version field, no rotation or revocation story, no
context separation in the key schedule beyond the `whisper/v1`
labels: two applications sharing `K` share everything. Trial
decryption across candidate keys (the usual rotation workaround)
creates a decryption oracle and ambiguity about which key a blob
belongs to. Any real deployment would need an external, authenticated
framing layer — at which point the honest question is why the inner
construction is a research toy at all.

## 11. Implementation considerations

- Implementations MUST follow Sections 5–7 byte-for-byte, including
  label strings, length encodings, padding, counter start values,
  and truncation points. "Close to Whisper-1" is a different,
  unanalysed construction.
- Validate key/nonce lengths before any cryptographic operation;
  raise `ValueError` (reference API) for programmer errors and
  `InvalidTag` for every authentication failure.
- Never release plaintext before both checks pass (Section 7).
- Reject plaintexts that would wrap the ChaCha20 counter
  (Section 3.3) instead of wrapping.
- The reference implementation uses only the Python standard
  library (`hashlib`, `hmac`, and hand-written ChaCha20/Poly1305).
  Hand-written primitives are for study; they are slower and less
  side-channel-resistant than audited native code (Section 10.6).
- Benchmarks, when published at integration, must label the
  pure-Python implementation as slow and state hardware and
  methodology; performance is not a design goal of Whisper-1.

## 12. References

### 12.1 Normative (primitives and encodings)

- [RFC8439] Nir, Y. and A. Langley, "ChaCha20 and Poly1305 for
  IETF Protocols", RFC 8439, June 2018. (ChaCha20 block function,
  Poly1305 one-time authenticator, AEAD construction and MAC input
  format, primitive test vectors.)
- [RFC2104] Krawczyk, H., Bellare, M., and R. Canetti, "HMAC:
  Keyed-Hashing for Message Authentication", RFC 2104,
  February 1997.
- [FIPS180-4] National Institute of Standards and Technology,
  "Secure Hash Standard (SHS)", FIPS PUB 180-4. (SHA-256.)

### 12.2 Informative (design lineage and analysis)

- [RFC5297] Rogaway, P. and T. Shrimpton, "Synthetic Initialization
  Vector (SIV) Authenticated Encryption Using the Advanced
  Encryption Standard (AES)", RFC 5297, October 2008. (AES-SIV:
  the standardised SIV construction Whisper-1 is inspired by and
  must not be confused with.)
- [RFC8452] Gueron, S., Langley, A., and Y. Lindell, "AES-GCM-SIV:
  Nonce Misuse-Resistant Authenticated Encryption", RFC 8452,
  April 2019.
- Rogaway, P. and T. Shrimpton, "Deterministic
  Authenticated-Encryption: A Provable-Security Treatment of the
  Key-Wrap Problem", EUROCRYPT 2006. (DAE security definitions;
  S2V + CTR lineage.)
- Rogaway, P., "Authenticated-Encryption with Associated-Data",
  ACM CCS 2002. (AEAD definitions.)
- Namprempre, C., Rogaway, P., and T. Shrimpton, "Reconsidering
  Generic Composition", EUROCRYPT 2014. (Composition of encryption
  and authentication; why "encrypt-then-MAC, roughly" is not a
  proof.)
- Hoang, V. T., Reyhanitabar, R., Rogaway, P., and D. Vizár,
  "Online Authenticated-Encryption and its Nonce-Reuse
  Misuse-Resistance", CRYPTO 2015. (MRAE definitions and AEZ.)
- Grubbs, P., Lu, J., and T. Ristenpart, "Partitioning Oracle
  Attacks", USENIX Security 2021; and Albertini, A. et al., "How to
  Abuse and Fix Authenticated Encryption Without Key Commitment",
  USENIX Security 2022. (Key-commitment failures in widely used
  AEADs; the analysis Whisper-1 has not had.)

## Appendix A. Design summary (non-normative)

```text
Whisper-1 = SIV-derived per-message key+nonce
          + ChaCha20 encryption (counter 1..)
          + Poly1305 over RFC 8439 MAC input (counter-0 key)
          + HMAC echo mask on the tag
          + SIV recomputation check on decryption
          - proof, review, constant-time implementation,
            forward secrecy, key management, and any
            production suitability whatsoever
```

> **⚠️ research toy — do not use in production; novel crypto is
> guilty until proven innocent.**
