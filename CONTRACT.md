# Whisper Encryption — binding contract

> **⚠️ Research toy — do not use in production. Novel crypto is guilty
> until proven innocent.** This banner (or equivalent wording) appears in
> the README, SPEC.md, demo page, and package docstring.

Crazy Concepts "Future Stack": a new authenticated-encryption
construction as a research example. Python standard library only for the
reference implementation. GeltraxGT only.

## The construction (Whisper-1)

Composed from standard primitives — ChaCha20 (RFC 8439), Poly1305
(RFC 8439), HMAC-SHA256 (RFC 2104 / FIPS 180-4) — with two twists:

1. **SIV-style nonce-misuse resistance.** A synthetic IV is derived from
   key, nonce, associated data and plaintext, so repeating a nonce with
   a different plaintext does not reuse a keystream (unlike raw
   ChaCha20-Poly1305 / AES-GCM). Identical (key, nonce, AD, plaintext)
   encrypts deterministically — equality leakage, documented honestly.
2. **Echo-masked tag.** The Poly1305 tag is XOR-masked with an
   HMAC "echo" bound to SIV + nonce + AD, and decryption additionally
   recomputes and checks the SIV. Two independent authentication checks
   must both pass before any plaintext is released.

### Parameters

- Key: 32 bytes. Nonce: 16 bytes. SIV: 16 bytes. Tag: 16 bytes.
- Output blob: `SIV || ciphertext || tag` (nonce is a parameter,
  transmitted/stored by the caller, like other AEADs).

### Key schedule (domain-separated HMAC-SHA256)

```
K_siv  = HMAC-SHA256(K, "whisper/v1/siv")
K_enc  = HMAC-SHA256(K, "whisper/v1/enc")
K_echo = HMAC-SHA256(K, "whisper/v1/echo")
```

### Encryption

```
SIV   = HMAC-SHA256(K_siv,
          "siv" || nonce || u64le(len(AD)) || AD
                || u64le(len(PT)) || PT)[0:16]
Km    = HMAC-SHA256(K_enc, "msg" || SIV || nonce)
poly_key = ChaCha20-block(Km, nonce12=SIV[0:12], counter=0)[0:32]
CT    = PT XOR ChaCha20-keystream(Km, nonce12=SIV[0:12], counter=1..)
poly_input = AD || pad16(AD) || CT || pad16(CT)
             || u64le(len(AD)) || u64le(len(CT))
echo  = HMAC-SHA256(K_echo,
          "echo" || SIV || nonce || u64le(len(AD)) || AD)[0:16]
tag   = Poly1305(poly_key, poly_input) XOR echo
blob  = SIV || CT || tag
```

### Decryption

Parse `SIV || CT || tag` (reject blobs shorter than 32 bytes). Derive
`Km`, `poly_key`, `echo` as above; verify tag with constant-time
compare; decrypt; recompute SIV from recovered plaintext; verify with
constant-time compare. **Both** checks must pass. Any failure raises
`InvalidTag`; no plaintext is returned on failure. Wrong key/nonce/AD
lengths raise `ValueError`.

### Public API (`whisper/__init__.py` re-exports)

```python
encrypt(key: bytes, nonce: bytes, plaintext: bytes,
        associated_data: bytes = b"") -> bytes          # blob
decrypt(key: bytes, nonce: bytes, blob: bytes,
        associated_data: bytes = b"") -> bytes          # plaintext
class InvalidTag(Exception)
KEY_LEN = 32; NONCE_LEN = 16; SIV_LEN = 16; TAG_LEN = 16
```

## Slice ownership

- **A — core** (`~/workspace/whisper-encryption-a`, branch `slice-a-core`):
  `whisper/chacha.py` (ChaCha20 block + keystream, RFC 8439),
  `whisper/poly1305.py`, `whisper/core.py` (schedule, encrypt, decrypt,
  InvalidTag), `whisper/__init__.py`, `tests/test_core.py`,
  `tests/test_vectors.py`, `vectors.json` (generated test vectors:
  key/nonce/AD/PT/blob hex, at least 6 cases incl. empty PT, empty AD,
  long PT > 64 bytes, unicode PT), `scripts/gen_vectors.py`.
  Validate ChaCha/Poly1305 against RFC 8439 vectors in tests.
- **B — spec + cryptanalysis + misuse experiments**
  (`~/workspace/whisper-encryption-b`, branch `slice-b-spec`):
  `SPEC.md` (RFC-style: abstract, notation, construction, security
  considerations, test vectors section referencing vectors.json),
  `docs/CRYPTANALYSIS.md` (attack our own design: equality leakage,
  SIV birthday bound, key commitment, length leakage, timing/side
  channels in pure Python, deterministic-encryption dictionary risk,
  what a real review would demand), `experiments/misuse.py`
  (nonce-reuse experiment: Whisper vs raw ChaCha20-Poly1305-style reuse
  showing keystream-reuse XOR leak in the latter, not the former;
  tamper experiment: flip every byte position class, all rejected),
  `tests/test_misuse.py` (nonce misuse, tamper, wrong AD/key/nonce).
  B may import the contract API; if core is not merged yet, write
  experiments against the contract and note integration will run them.
  To avoid depending on A, B may vendor a minimal import shim ONLY in
  experiments/ if needed — prefer waiting semantics: tests must pass
  once A is merged; coordinator runs full suite at integration.
- **C — demo visualiser** (`~/workspace/whisper-encryption-c`,
  branch `slice-c-demo`): `web/index.html`, `web/whisper.css`,
  `web/whisper.js` — real in-browser Whisper-1 (ChaCha20 + Poly1305 in
  JS, HMAC-SHA256 via WebCrypto) cross-compatible with the Python
  reference (same vectors), encrypt/decrypt visualiser showing SIV,
  keystream, CT, tag steps; tamper button showing rejection; banner;
  loading state, never blank; no external resources; keyboard
  accessible; `tests/test_web_contract.py` (static contract checks).
  Root `index.html` redirects to `web/`.

## Integration (coordinator)

Merge A/B/C after green PR CI (Python 3.10 + 3.12, unittest). Then
integration PR: `benchmarks/bench.py` + `benchmarks/RESULTS.md`
(Whisper pure-Python vs HMAC-SHA256/BLAKE2b stdlib vs native
AES-256-GCM / ChaCha20-Poly1305 via `openssl speed`, labelled hardware
and methodology; pure-Python labelled slow), misuse experiment results
recorded, screenshots + GIF of demo, full README with banner, Pages
deploy + live 200, fresh-clone verification.

## Rules

Real PRs/issues around real slices; no backdating, no farming. Honest
claims only; the research-toy banner everywhere. Never read/print/commit
credential values. Nothing on Geltrax69.
