# Cryptanalysis of Whisper-1 — attacking our own design

> **⚠️ research toy — do not use in production; novel crypto is
> guilty until proven innocent.**

This document is the adversarial companion to
[`SPEC.md`](../SPEC.md). Its job is to attack Whisper-1 as hard as
honesty allows: name every leak, quantify every bound, question
every twist, and state plainly what real cryptanalysis would demand
before anyone could even *think* about production use.

Bottom line up front:

- **No practical break is claimed or found here** under standard
  assumptions (HMAC-SHA256 as a PRF, ChaCha20 as a PRF/PRP,
  Poly1305 as a one-time authenticator). That sentence is worth
  very little: it is a desk analysis by the design's own authors,
  with no proof, no independent review, and no side-channel
  evaluation. Absence of an attack in this document is not evidence
  of security.
- **Known, inherent leakage exists by design**: deterministic
  equality under a repeated `(key, nonce, AD, PT)` tuple, exact
  plaintext-length leakage, and a 128-bit SIV birthday bound that
  re-opens keystream/Poly1305-key reuse for a colliding pair.
- **The echo mask's marginal value is questionable.** It is
  plausible defence-in-depth against partial subkey compromise and
  redundant in the normal model. It also moves the tag away from
  the standard Poly1305 tag, making any future proof harder, not
  easier. Section 8 argues both sides and does not resolve it.
- **The reference implementation is pure Python** and therefore
  slow, not constant-time, and unable to zeroise secrets. Even a
  perfect construction would not be deployable in this form.

If you are looking for an AEAD to use, stop reading and use an
established one: ChaCha20-Poly1305 [RFC8439] or AES-GCM with
disciplined unique nonces, or AES-SIV [RFC5297] / AES-GCM-SIV
[RFC8452] when nonce misuse is a realistic failure mode, from an
audited library.

## 1. Threat model and method

We consider an attacker who can:

- observe blobs, nonces, and AD (all public except the key);
- obtain encryptions of chosen plaintexts/AD under chosen nonces,
  including deliberately repeated nonces (the misuse setting);
- submit chosen blobs/nonces/AD to a decryption oracle and learn
  only success/failure (plus, in Section 7, timing);
- do large amounts of offline computation, but not break
  HMAC-SHA256, ChaCha20, or Poly1305 as primitives.

We do **not** assume the attacker knows the key, except in the
explicit partial-compromise scenarios of Section 8. Key generation,
endpoint compromise, and traffic metadata beyond length are out of
scope — which is itself a limitation, because real systems fail
there first.

Method: manual composition analysis against the DAE/MRAE literature
(Rogaway–Shrimpton 2006; Hoang et al. 2015), bound arithmetic,
reuse-condition analysis for each derived value, and an
implementation review of what "pure Python" actually implies. No
automated proof assistant, no formal model, no fuzzing campaign is
claimed in this document; Section 12 lists those as demands, not
accomplishments.

### Summary of findings

| # | Issue | Severity for a toy | Would block production? |
|---|---|---|---|
| 2 | Deterministic equality leakage + dictionary/confirmation risk | Inherent, documented | Yes, unless DAE leakage is acceptable and modelled |
| 3 | 128-bit SIV birthday bound; collision ⇒ keystream + Poly1305-key reuse | Bounded, quantified | Yes without message limits per key+nonce |
| 4 | Key commitment unproven (partitioning-oracle class) | Unknown | Yes for password/multi-key contexts |
| 5 | Exact length leakage, no padding | Inherent | Depends on application; often yes |
| 6 | Poly1305 one-time-key reuse conditions | Narrow but catastrophic when hit | Needs proof the conditions are as narrow as argued |
| 7 | Pure-Python timing/cache side channels, no zeroisation | Real | Yes, absolutely |
| 8 | Echo mask: marginal value unproven, proof cost real | Design smell | Needs justification or removal |
| 9 | No forward secrecy; static key decrypts everything | Inherent | Yes for messaging-like uses |
| 10 | Multi-user / key-rotation / context gaps; no key ID or version in blob | Structural | Yes without an external framing/key-management layer |
| 11 | Composition has no proof; not equivalent to AES-SIV or RFC 8439 AEAD | Fundamental | Yes. This is the headline. |

## 2. Deterministic equality leakage and dictionary risk

Whisper-1 encryption is a deterministic function of
`(K, nonce, AD, PT)`. Therefore:

- **Equality is leaked exactly.** Same tuple ⇒ same blob, byte for
  byte. Under a reused nonce (the very misuse scenario the design
  tolerates), an observer learns the full equality pattern of
  `(AD, PT)` pairs: which messages repeat, how often, and in what
  order. Frequency analysis over a small message space (status
  codes, yes/no answers, salary bands, diagnosis codes, vote
  choices) can identify plaintexts from distribution alone, without
  any key.
- **Confirmation / dictionary attacks need an oracle or a weak
  key — be precise.** Without the key and without an encryption
  oracle, an observer cannot test a guessed plaintext offline: the
  SIV is a keyed PRF output, so a blob alone does not confirm a
  guess. The risk materialises when any of these hold:
  1. the attacker can get candidate plaintexts encrypted under the
     same key, nonce, and AD (an encryption oracle — common when
     the attacker is also a legitimate user of the system), then
     compare blobs;
  2. the key is derived from a low-entropy secret (password), so
     key guesses and plaintext guesses can be tested together
     offline against a captured blob;
  3. the same key+nonce+AD context is shared across users or
     tenants, so one user's known plaintext identifies another's
     identical blob.
- **Nonce discipline changes the picture, and cuts both ways.**
  With a fresh unique nonce per message, equality is hidden (the
  SIV input changes), which is better than a pure no-nonce DAE
  scheme. But that means the equality leak appears exactly when
  nonce generation fails — counters reset after reinstall, VMs
  cloned with snapshot state, random generators reseeded badly —
  which is when the system is already in trouble and least likely
  to notice an additional leak.
- **AD is part of the equality tuple.** Same PT under different AD
  gives unrelated blobs. That helps if AD carries per-message
  context (message ID, timestamp, recipient), and hurts nobody —
  but callers who put a constant AD (e.g. an application name)
  get no such benefit, and AD canonicalisation bugs silently change
  the tuple.

This leakage class is the accepted price of SIV/DAE-style misuse
resistance (AES-SIV has it too), but "accepted in the literature"
means "modelled in a security definition and judged acceptable for
specific applications", not "free". Whisper-1 has no such model or
judgement behind it.

## 3. The SIV birthday bound (128 bits)

The SIV is a 128-bit truncation of an HMAC. Among `q` messages
under the **same key and same nonce** with distinct `(AD, PT)`,
the probability of at least one SIV collision is approximately
`q^2 / 2^129` for `q << 2^64`:

| Messages under one key+nonce `q` | Approx. collision probability |
|---|---|
| `2^20` (~1M) | `2^-89` |
| `2^32` (~4B) | `2^-65` |
| `2^48` | `2^-33` |
| `2^56` | `2^-17` |
| `2^64` | ~39% (`1 - exp(-1/2)`) |

Why a collision matters: identical SIV + identical nonce ⇒
identical `Km = HMAC(K_enc, "msg" || SIV || nonce)`, identical
ChaCha20 nonce `SIV[0:12]`, hence identical keystream and identical
Poly1305 one-time key for two *different* plaintexts. That is
precisely the raw-reuse catastrophe Whisper-1 exists to prevent,
returning for the colliding pair:

- `CT1 XOR CT2 = PT1 XOR PT2` (confidentiality loss for the pair;
  full recovery of one plaintext if the other is known/guessed);
- Poly1305 one-time-key reuse (Section 6), mitigated only in some
  sub-cases by differing echo masks.

Important scoping, in the design's favour:

- **Collisions across different nonces are far less harmful.**
  Same SIV, different nonce ⇒ different `Km` (nonce is in the
  `Km` input), different echo, and SIV recomputation under the
  wrong nonce fails. No keystream reuse follows.
- **Collisions across different keys do not interact** at all;
  subkeys differ.
- **Partial collisions do not reuse anything.** `SIV[0:12]`
  colliding while the full SIV differs still gives a different
  `Km`, because `Km` binds the full 16-byte SIV. The ChaCha20
  nonce alone never determines the keystream.
- With unique random 128-bit nonces, harmful collisions need a
  nonce collision *and* an SIV collision in the same context, which
  is not the binding constraint. The bound binds exactly in the
  misuse scenario: a fixed or frequently repeated nonce carrying
  many messages. A system that reuses one nonce for `2^48`
  messages has a `2^-33` catastrophic-pair probability and, long
  before that, total equality leakage (Section 2). Message limits
  per key+nonce would be mandatory in any serious design; Whisper-1
  imposes none.

Multi-target note: with many keys in a system, an attacker hunting
*any* key's collision or *any* key recovery gets a multi-target
advantage roughly linear in the number of targets for key search.
256-bit keys keep that comfortable; the 128-bit SIV/tag sizes are
the ceilings that matter.

## 4. Key-commitment analysis

Modern AEAD analysis asks not only "can a blob be forged under the
right key?" but "can one blob be valid under *many* keys, or under
two different `(key, nonce, AD, PT)` contexts?" Failures here —
partitioning oracle attacks (Grubbs–Lu–Ristenpart 2021; Albertini
et al. 2022) — broke real password-based and multi-key deployments
of AES-GCM and ChaCha20-Poly1305, whose tags do not commit to the
key.

Where does Whisper-1 stand? **Unproven, with reasons for cautious
optimism and no right to claim the property:**

Arguments that binding is strong by construction:

- The SIV is a keyed PRF over `(nonce, AD, PT)`; a blob carries its
  SIV in the clear, and decryption recomputes it from the recovered
  PT. For a fixed blob+nonce+AD to decrypt successfully under a
  second key, that key must simultaneously produce the transmitted
  SIV from the recovered plaintext *and* a matching masked tag.
- The echo binds `(SIV, nonce, AD)` under a separate subkey, and
  `Km` binds `(SIV, nonce)`, so nonce/AD context is woven through
  three domain-separated derivations, not merely appended to a MAC
  input.
- Two 128-bit checks must pass. Naively, a random wrong key passes
  with probability around `2^-256` — but see the warning below.

Reasons not to claim key commitment:

- **No game has been defined or analysed.** Committing-AEAD notions
  (CMT-1 and relatives) distinguish commitment to key, nonce, AD,
  and plaintext, against attackers who *craft* blobs rather than
  guess keys. Poly1305 is a polynomial authenticator; the history
  of partitioning attacks is precisely that polynomial structure
  lets a crafted tag be valid for many keys at once. Whether the
  echo mask plus SIV recomputation actually blocks that crafting —
  or merely makes it less obvious — is an open analysis question,
  not a settled fact.
- **The two checks are correlated, not independent.** `Km`,
  `poly_key`, echo, and SIV all derive from the same master key
  through related HMAC inputs. Multiplying `2^-128 × 2^-128` and
  declaring 256-bit commitment/authenticity would be exactly the
  kind of arithmetic this document exists to prevent. The honest
  statement is: per-attempt forgery resistance is at most
  128-bit-class, commitment strength unknown.
- **Password-derived keys remain dangerous regardless.** If `K`
  comes from a low-entropy password, an attacker with a captured
  blob can test password guesses offline at HMAC speed; Whisper-1
  contains no password-hardening, and the deterministic SIV makes
  each guess cleanly testable. Key commitment does not rescue a
  weak key; a proper password KDF and a committing construction
  from the literature would both be needed.

Verdict: do not rely on Whisper-1 for any application that needs
key/context commitment (password-based encryption, multi-recipient
or key-ambiguous framing, abuse-reporting-style moderation). It
might have the property. "Might" is not a basis for deployment.

## 5. Length leakage

`len(blob) = len(PT) + 32`, exactly. There is no padding, no
length hiding, and AD length is visible to anyone who sees the AD.
Consequences are the standard ones and they are not theoretical:
message-type fingerprinting, secret-length inference (passwords,
PINs, amounts with distinctive digit counts), and traffic analysis
over time. Encrypting compressed data that mixes secrets with
attacker-controlled input invites compression-oracle attacks of the
CRIME/BREACH family; Whisper-1 does nothing to prevent a caller
from doing that. Any real system would need a padding policy
designed for its traffic, which is application-specific work this
toy does not do.

## 6. Poly1305 one-time-key reuse conditions

Poly1305 is a **one-time** authenticator: two tags under the same
`poly_key` over different inputs let an attacker solve for the
clamped `r` (up to a small set of candidates) and forge tags for
that key thereafter. So the exact reuse conditions matter:

`poly_key = ChaCha20-block(Km, SIV[0:12], counter=0)[0:32]`, with
`Km = HMAC(K_enc, "msg" || SIV || nonce)`.

Reuse of `poly_key` for two different `poly_input`s requires, in
practice, one of:

1. **Identical `(K, nonce, AD, PT)`** — deterministic repeat. Same
   SIV, same CT, same tag. No new information; this is equality
   leakage (Section 2), not authenticator reuse in the harmful
   sense.
2. **Full SIV collision under the same key and nonce, with
   different `(AD, PT)`** — Section 3. Same `Km`, same ChaCha
   nonce, same `poly_key`, different inputs. Sub-cases:
   - Same AD, different PT: echo is identical too, so the mask
     cancels in the tag difference and the classic two-tag
     `r`-recovery applies directly, alongside keystream XOR
     leakage. Worst case.
   - Different AD (and PT): echoes differ by an unknown PRF output,
     so observed tags are masked by different unknowns and direct
     `r`-recovery is obstructed. Keystream XOR leakage still
     applies in full. Do not over-celebrate: this is the echo
     accidentally helping in a scenario whose probability is
     already governed by the birthday bound.
3. **A `Km` collision or ChaCha20 block collision** across
   different `(SIV, nonce)` pairs — 256-bit-class events, not the
   binding constraint.
4. **Implementation failure**: e.g. a bug that derives `poly_key`
   from the nonce alone, reuses counter 0 for encryption, or
   caches `Km` across messages. The construction's safety here is
   entirely a property of correct implementation of Sections 5–6
   of the spec; there is no structural tripwire.

Note what does **not** cause reuse: nonce reuse alone (SIV changes
⇒ `Km` and ChaCha nonce change), `SIV[0:12]` prefix collisions
alone (`Km` binds the full SIV), and AD changes alone (SIV binds
AD). That narrowness is the design working as intended — subject
to the birthday bound and to a proof that does not exist.

## 7. Pure-Python timing and cache side channels

The reference implementation is Python standard library only. That
is a deliberate study choice and a deployment disqualifier:

- **Arithmetic is not constant-time.** ChaCha20 quarter-rounds in
  Python operate on arbitrary-precision ints with value-dependent
  timing; Poly1305's big-integer multiply-and-reduce has
  operand-size- and value-dependent timing; list indexing, slicing,
  and allocation patterns leak through caches and timing on a shared
  machine.
- **The two-check order is observable in principle.** Decryption
  verifies the tag, then decrypts, then verifies the SIV. Both
  failures raise the same `InvalidTag`, but a tag failure returns
  earlier than an SIV failure, and both differ from success. A
  decryption-oracle attacker with fine timing could learn *which*
  check a crafted blob passed — information the API contract tries
  not to give. `hmac.compare_digest` makes each comparison
  constant-time; it does not make the surrounding control flow so.
- **Early exits leak structure.** Short-blob rejection, length
  validation, and exception paths all have distinct timing. None of
  this is fixable by Python-level tweaks with any confidence.
- **Secrets cannot be zeroised.** Keys, subkeys, `Km`, `poly_key`,
  and plaintext live in immutable `bytes`/`int` objects; copies
  proliferate through slicing and HMAC internals, the garbage
  collector's schedule is not a security boundary, and memory
  disclosure (core dumps, swap, `/proc`, another bug) recovers them.
- **HMAC/SHA-256 via `hashlib`** is C code and comparatively
  well-behaved, but it is surrounded by Python glue, and "the hash
  is probably constant-time" is not a side-channel evaluation.

A production version would need a constant-time native
implementation, audited memory handling, and side-channel testing
(timing measurement, cache-attack review) on target hardware.
Whisper-1 has none of that and claims none of that.

## 8. The echo mask: value questioned

The tag is `Poly1305(poly_key, poly_input) XOR echo`, where
`echo = HMAC(K_echo, "echo" || SIV || nonce || len(AD) || AD)[0:16]`.

**The sceptical case:**

- In the normal model (master key secret, primitives sound), the
  echo adds no measurable security. Forgery resistance is bounded
  by the 128-bit tag size; XORing a deterministic PRF output into
  the tag does not add transmitted bits or entropy. An attacker
  guessing tags faces `2^-128` per attempt with or without the echo.
- It does not bind CT or PT directly (only via the SIV), does not
  bind lengths beyond AD's, and is identical across the
  deterministic-repeat case, so it changes nothing there.
- It costs analysability. The transmitted tag is no longer a
  Poly1305 tag, so neither the RFC 8439 AEAD analysis nor generic
  composition results apply even by analogy. Every future proof
  obligation gets a bespoke term. Complexity in a novel
  construction is a liability that must be paid for with
  demonstrated benefit.
- It invites false confidence: "two independent checks" and
  "masked tag" sound like defence in depth, and Section 4 explains
  why the checks are not independent in the sense that would let
  their strengths multiply.

**The defence case:**

- **Partial subkey compromise.** All subkeys derive from `K`, so
  this only matters if a subkey leaks without the master key
  (memory disclosure of a cached subkey, a side channel against one
  derivation). Then: leaked `poly_key`/`K_enc` alone does not let
  an attacker forge a tag for a fresh `(SIV, nonce, AD)` without
  the echo; leaked `K_siv` alone does not yield keystreams or tags.
  Compartmentation is real, if narrow.
- **SIV-collision sub-case.** As noted in Section 6, differing
  echoes obstruct direct Poly1305 `r`-recovery when a collision
  pair has different AD.
- **Context binding.** The echo is one more place where nonce and
  AD are bound under a dedicated subkey, which may help the
  (unproven) commitment story of Section 4.

**Our verdict:** plausible defence-in-depth, unproven marginal
value, definite proof cost. A serious redesign would either produce
an analysis showing a concrete attack the echo prevents (in a
stated model, e.g. subkey-leakage resilience), or remove it and
move closer to a standard composition that existing proof
techniques can grip. Keeping it because it feels safer is how novel
crypto goes wrong. It stays in Whisper-1 because `CONTRACT.md`
fixes the construction and this document's job is to question it
honestly, not to silently redesign it.

## 9. No forward secrecy

Whisper-1 uses a static symmetric key. Compromise of `K` at any
time decrypts every blob ever produced under `K` and enables
forgery of new ones indistinguishable from old. There is no
ephemeral key agreement, no ratcheting, no per-session or
per-message key evolution, and deterministic blobs under a repeated
nonce remain linkable even after the fact. Messaging, transport,
and stored-data applications that need forward secrecy (or
post-compromise security) need a protocol around the AEAD —
Whisper-1 is not that protocol and does not pretend to be.

## 10. Multi-user, key-rotation, and context gaps

- **Shared key = shared everything.** Every holder of `K` can
  decrypt and forge every blob. There is no sender authentication,
  no non-repudiation, no per-user separation, and cross-user
  equality leakage if nonce/AD discipline is shared. Per-user or
  per-context keys must be derived and managed externally;
  Whisper-1 neither does it nor can enforce that callers do.
- **No key ID, no version, no context in the blob.** The blob is
  `SIV || CT || tag` and nothing else (SPEC Section 8). Rotation
  therefore means external metadata or trial decryption across
  candidate keys — the latter creating a decryption oracle and
  ambiguity about which key/context a blob belongs to, precisely
  the setting where unproven key commitment (Section 4) bites.
- **Key schedule has no application context.** Subkey labels are
  `whisper/v1/...` with no application, tenant, or purpose string.
  Two applications sharing `K` (against SPEC Section 3.1) share
  subkeys, SIV space, and equality patterns. Domain separation
  *within* Whisper-1 is done; separation *between deployments* is
  the caller's unenforced responsibility, conventionally via
  distinct keys and context-rich AD.
- **Replay, reordering, truncation of a stream** are not addressed:
  each blob is independently valid forever. Sequence, expiry, and
  stream integrity must be bound via AD/nonce by a surrounding
  protocol that does not exist here.
- **Whole-message only.** No streaming/chunked mode; large inputs
  must be buffered, with the ChaCha20 counter limit of SPEC
  Section 3.3 as a hard ceiling and memory exhaustion as a
  practical denial-of-service consideration for decryption of
  attacker-supplied blobs.

## 11. Other observations

- **Domain-separation encodings check out at desk level.** SIV
  input: fixed-length nonce, length-prefixed AD and PT — unambiguous.
  `Km` input: fixed-length SIV and nonce. Echo input: fixed-length
  SIV and nonce, length-prefixed AD. Labels (`"siv"`, `"msg"`,
  `"echo"`, `whisper/v1/...`) are distinct, and subkeys are
  separated before labels are even considered. No encoding ambiguity
  attack was found; "none found at desk level" is the operative
  phrase.
- **Truncations are sized sanely.** SIV and echo are 128-bit
  truncations of HMAC-SHA256; tag is Poly1305's native 128 bits.
  The ceilings in Sections 3–4 come from these sizes, not from any
  shorter truncation.
- **ChaCha20 nonce truncation is compensated, not free.**
  `SIV[12:16]` does not enter the ChaCha20 nonce, but enters `Km`,
  the echo, and the SIV check. An attacker cannot exploit the
  96-bit nonce space independently of the 128-bit SIV space
  because `Km` changes with the full SIV — again, desk-level
  reasoning awaiting proof.
- **Related-key and cross-protocol use** are excluded by fiat
  (SPEC Section 3.1: never share `K`), not by mechanism. HMAC-based
  derivation is a reasonable related-key posture, but unanalysed
  here.
- **Quantum considerations** are the generic symmetric ones:
  Grover search halves effective key-search strength (256-bit key
  ⇒ ~128-bit quantum search), and quantum collision finding would
  erode the SIV birthday bound in theory. Whisper-1 makes no
  post-quantum claim; neither does any comparable symmetric AEAD
  without explicit analysis.
- **Decryption-oracle rate limits matter.** 128-bit-class forgery
  resistance assumes online attempts are counted and limited by
  the surrounding system. An unthrottled, high-throughput
  decryption oracle is an operational failure no tag size fixes.

## 12. What real cryptanalysis and review would demand

Before Whisper-1 — or anything like it — could be *considered* for
production, at minimum:

1. **A precise security definition.** Which game: DAE, MRAE
   (nonce-misuse), committing AEAD, subkey-leakage resilience?
   What leakage (equality, length) is explicitly allowed? Without
   this, "secure" is undefined and every claim is marketing.
2. **A proof or a serious reduction attempt**, from stated
   assumptions (HMAC-SHA256 as PRF, ChaCha20 as PRF, Poly1305 as
   one-time MAC), handling the bespoke composition: SIV-derived
   key *and* nonce, echo-masked tag, double-check decryption.
   Expect the echo mask (Section 8) and the correlated checks
   (Section 4) to be where the proof gets hard — that difficulty
   is information about the design.
3. **Independent cryptanalysis by people who did not design it**,
   over time, in public: composition attacks, commitment/
   partitioning analysis, misuse-model edge cases, related-key and
   multi-user settings. Self-review, including this document, does
   not count.
4. **A constant-time, memory-safe native implementation** with
   audited secret handling, plus side-channel evaluation (timing,
   cache, and where relevant power/EM) on target platforms.
   Pure Python is disqualified (Section 7).
5. **Implementation assurance**: primitive vectors (RFC 8439),
   construction vectors (`vectors.json`), fuzzing of the parser
   and error paths, differential testing against an independent
   implementation, static analysis, and misuse-resistant API design
   (who generates nonces, what happens on RNG failure, how keys
   are typed and separated).
6. **Key-management and protocol design**: generation, storage,
   rotation, revocation, per-context separation, framing with key
   IDs and versions, replay/freshness, forward secrecy if the
   application needs it. An AEAD alone is never a system.
7. **Standardisation-grade scrutiny** before wide deployment:
   public specification review, interoperable implementations,
   and years of survived attack — the process AES-SIV and
   AES-GCM-SIV went through and Whisper-1 has not.

Until all of that exists, the correct production decision is to
use an established construction. Whisper-1's contribution is a
clearly specified toy, an honest attack on it, and runnable
experiments (`experiments/misuse.py`) showing the one failure mode
it does fix — raw keystream reuse under nonce repetition — and,
by determinism, the equality leak it does not.

## References

See SPEC.md Section 12 for full citations: [RFC8439] ChaCha20 and
Poly1305, [RFC2104] HMAC, [RFC5297] AES-SIV, [RFC8452] AES-GCM-SIV,
Rogaway–Shrimpton (EUROCRYPT 2006) on deterministic AE,
Namprempre–Rogaway–Shrimpton (EUROCRYPT 2014) on generic
composition, Hoang–Reyhanitabar–Rogaway–Vizár (CRYPTO 2015) on
nonce-misuse resistance, and Grubbs–Lu–Ristenpart (USENIX Security
2021) plus Albertini et al. (USENIX Security 2022) on partitioning
oracles and key commitment.

> **⚠️ research toy — do not use in production; novel crypto is
> guilty until proven innocent.**
