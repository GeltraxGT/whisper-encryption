"use strict";
/*
 * Whisper-1 demo visualiser — real in-browser implementation.
 *
 * Construction (binding contract, CONTRACT.md):
 *   K_siv/K_enc/K_echo = HMAC-SHA256(K, "whisper/v1/siv"|"enc"|"echo")
 *   SIV  = HMAC(K_siv, "siv"||nonce||u64le(lenAD)||AD||u64le(lenPT)||PT)[0:16]
 *   Km   = HMAC(K_enc, "msg"||SIV||nonce)
 *   poly_key = ChaCha20-block(Km, nonce12=SIV[0:12], counter=0)[0:32]
 *   CT   = PT XOR ChaCha20 keystream (Km, SIV[0:12], counter>=1)
 *   echo = HMAC(K_echo, "echo"||SIV||nonce||u64le(lenAD)||AD)[0:16]
 *   tag  = Poly1305(poly_key, AD||pad16||CT||pad16||u64le(lenAD)||u64le(lenCT)) XOR echo
 *   blob = SIV || CT || tag        (key 32 B, nonce 16 B)
 *
 * ChaCha20 and Poly1305 are implemented here in plain JS (Poly1305 with
 * BigInt); HMAC-SHA256 uses WebCrypto (crypto.subtle). No external code.
 *
 * Research toy — do not use in production; novel crypto is guilty until
 * proven innocent.
 */

/* ---------------- byte helpers ---------------- */

function bytesToHex(bytes) {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

function hexToBytes(hex) {
  const clean = String(hex).replace(/\s+/g, "").toLowerCase();
  if (clean.length % 2 !== 0 || /[^0-9a-f]/.test(clean)) {
    throw new Error("not valid hex (even length, 0-9a-f only)");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function utf8Encode(text) {
  return new TextEncoder().encode(text);
}

function utf8Decode(bytes) {
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function u64le(n) {
  const out = new Uint8Array(8);
  let v = BigInt(n);
  for (let i = 0; i < 8; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function pad16(bytes) {
  const rem = bytes.length % 16;
  return rem === 0 ? new Uint8Array(0) : new Uint8Array(16 - rem);
}

function xorBytes(a, b) {
  if (a.length !== b.length) throw new Error("xor length mismatch");
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

/* Constant-time-ish equality (lengths are public here). */
function ctEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function fingerprint(bytes) {
  /* Display-only truncation; never used for any check. */
  return bytesToHex(bytes.slice(0, 8)) + "…";
}

/* ---------------- ChaCha20 (RFC 8439) ---------------- */

function rotl32(v, c) {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function quarterRound(x, a, b, c, d) {
  x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 16);
  x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 12);
  x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 8);
  x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 7);
}

function load32le(bytes, off) {
  return (bytes[off] | (bytes[off + 1] << 8) |
          (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0;
}

function store32le(out, off, v) {
  out[off] = v & 0xff;
  out[off + 1] = (v >>> 8) & 0xff;
  out[off + 2] = (v >>> 16) & 0xff;
  out[off + 3] = (v >>> 24) & 0xff;
}

/* One 64-byte ChaCha20 block. key: 32 B, nonce12: 12 B, counter: uint32. */
function chacha20Block(key, nonce12, counter) {
  if (key.length !== 32) throw new Error("ChaCha20 key must be 32 bytes");
  if (nonce12.length !== 12) throw new Error("ChaCha20 nonce must be 12 bytes");
  const constants = utf8Encode("expand 32-byte k");
  const state = new Uint32Array(16);
  for (let i = 0; i < 4; i++) state[i] = load32le(constants, i * 4);
  for (let i = 0; i < 8; i++) state[4 + i] = load32le(key, i * 4);
  state[12] = counter >>> 0;
  for (let i = 0; i < 3; i++) state[13 + i] = load32le(nonce12, i * 4);

  const work = new Uint32Array(state);
  for (let round = 0; round < 10; round++) {
    quarterRound(work, 0, 4, 8, 12);
    quarterRound(work, 1, 5, 9, 13);
    quarterRound(work, 2, 6, 10, 14);
    quarterRound(work, 3, 7, 11, 15);
    quarterRound(work, 0, 5, 10, 15);
    quarterRound(work, 1, 6, 11, 12);
    quarterRound(work, 2, 7, 8, 13);
    quarterRound(work, 3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    store32le(out, i * 4, (work[i] + state[i]) >>> 0);
  }
  return out;
}

/* XOR data with the ChaCha20 keystream starting at initialCounter. */
function chacha20Xor(key, nonce12, initialCounter, data) {
  const out = new Uint8Array(data.length);
  let counter = initialCounter >>> 0;
  for (let off = 0; off < data.length; off += 64) {
    const block = chacha20Block(key, nonce12, counter);
    counter = (counter + 1) >>> 0;
    const take = Math.min(64, data.length - off);
    for (let i = 0; i < take; i++) out[off + i] = data[off + i] ^ block[i];
  }
  return out;
}

/* Raw keystream bytes (for display): XOR against zeroes. */
function chacha20Keystream(key, nonce12, initialCounter, length) {
  return chacha20Xor(key, nonce12, initialCounter, new Uint8Array(length));
}

/* ---------------- Poly1305 (RFC 8439), BigInt ---------------- */

function leBytesToBigInt(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

function bigIntToLeBytes(v, length) {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/* Poly1305 one-time authenticator. key: 32 B. Returns 16-byte tag. */
function poly1305Tag(key, message) {
  if (key.length !== 32) throw new Error("Poly1305 key must be 32 bytes");
  const rBytes = new Uint8Array(key.slice(0, 16));
  /* clamp r: r &= 0x0ffffffc0ffffffc0ffffffc0fffffff */
  rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
  rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
  const r = leBytesToBigInt(rBytes);
  const s = leBytesToBigInt(key.slice(16, 32));
  const p = (1n << 130n) - 5n;
  let acc = 0n;
  for (let off = 0; off < message.length; off += 16) {
    const chunk = message.slice(off, off + 16);
    const n = leBytesToBigInt(chunk) + (1n << BigInt(8 * chunk.length));
    acc = ((acc + n) * r) % p;
  }
  const tag = (acc + s) % (1n << 128n);
  return bigIntToLeBytes(tag, 16);
}

/* ---------------- HMAC-SHA256 via WebCrypto ---------------- */

async function hmacSha256(keyBytes, messageBytes) {
  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, messageBytes);
  return new Uint8Array(sig);
}

/* ---------------- Whisper-1 ---------------- */

const KEY_LEN = 32;
const NONCE_LEN = 16;
const SIV_LEN = 16;
const TAG_LEN = 16;

class InvalidTagError extends Error {
  constructor(check) {
    super("InvalidTag: authentication failed (" + check + " check)");
    this.name = "InvalidTag";
    this.check = check; /* "tag" or "siv" — shown for education only */
  }
}

function checkKeyNonce(key, nonce) {
  if (key.length !== KEY_LEN) {
    throw new Error("key must be " + KEY_LEN + " bytes (" + KEY_LEN * 2 + " hex chars), got " + key.length + " bytes");
  }
  if (nonce.length !== NONCE_LEN) {
    throw new Error("nonce must be " + NONCE_LEN + " bytes (" + NONCE_LEN * 2 + " hex chars), got " + nonce.length + " bytes");
  }
}

async function deriveSchedule(key) {
  const kSiv = await hmacSha256(key, utf8Encode("whisper/v1/siv"));
  const kEnc = await hmacSha256(key, utf8Encode("whisper/v1/enc"));
  const kEcho = await hmacSha256(key, utf8Encode("whisper/v1/echo"));
  return { kSiv, kEnc, kEcho };
}

async function computeSiv(kSiv, nonce, ad, pt) {
  const mac = await hmacSha256(kSiv, concatBytes(
    utf8Encode("siv"), nonce, u64le(ad.length), ad, u64le(pt.length), pt
  ));
  return mac.slice(0, SIV_LEN);
}

async function computeEcho(kEcho, siv, nonce, ad) {
  const mac = await hmacSha256(kEcho, concatBytes(
    utf8Encode("echo"), siv, nonce, u64le(ad.length), ad
  ));
  return mac.slice(0, TAG_LEN);
}

function polyInput(ad, ct) {
  return concatBytes(ad, pad16(ad), ct, pad16(ct),
                     u64le(ad.length), u64le(ct.length));
}

/* Returns { blob, steps } where steps carries every intermediate value
 * for the visualiser. */
async function whisperEncrypt(key, nonce, plaintext, associatedData) {
  checkKeyNonce(key, nonce);
  const ad = associatedData || new Uint8Array(0);
  const { kSiv, kEnc, kEcho } = await deriveSchedule(key);

  const siv = await computeSiv(kSiv, nonce, ad, plaintext);
  const km = await hmacSha256(kEnc, concatBytes(utf8Encode("msg"), siv, nonce));
  const nonce12 = siv.slice(0, 12);
  const polyKey = chacha20Block(km, nonce12, 0).slice(0, 32);
  const keystream = chacha20Keystream(km, nonce12, 1, plaintext.length);
  const ct = xorBytes(plaintext, keystream);
  const echo = await computeEcho(kEcho, siv, nonce, ad);
  const polyTag = poly1305Tag(polyKey, polyInput(ad, ct));
  const tag = xorBytes(polyTag, echo);
  const blob = concatBytes(siv, ct, tag);

  return {
    blob,
    steps: { kSiv, kEnc, kEcho, siv, km, polyKey, keystream, ct, echo, polyTag, tag },
  };
}

/* Returns plaintext bytes, or throws InvalidTagError. No plaintext is
 * released unless BOTH the tag check and the SIV recomputation pass. */
async function whisperDecrypt(key, nonce, blob, associatedData) {
  checkKeyNonce(key, nonce);
  const ad = associatedData || new Uint8Array(0);
  if (blob.length < SIV_LEN + TAG_LEN) {
    throw new InvalidTagError("length");
  }
  const siv = blob.slice(0, SIV_LEN);
  const ct = blob.slice(SIV_LEN, blob.length - TAG_LEN);
  const tag = blob.slice(blob.length - TAG_LEN);

  const { kSiv, kEnc, kEcho } = await deriveSchedule(key);
  const km = await hmacSha256(kEnc, concatBytes(utf8Encode("msg"), siv, nonce));
  const nonce12 = siv.slice(0, 12);
  const polyKey = chacha20Block(km, nonce12, 0).slice(0, 32);
  const echo = await computeEcho(kEcho, siv, nonce, ad);
  const expectedTag = xorBytes(poly1305Tag(polyKey, polyInput(ad, ct)), echo);
  if (!ctEqual(expectedTag, tag)) {
    throw new InvalidTagError("tag");
  }
  const pt = chacha20Xor(km, nonce12, 1, ct);
  const recomputedSiv = await computeSiv(kSiv, nonce, ad, pt);
  if (!ctEqual(recomputedSiv, siv)) {
    throw new InvalidTagError("siv");
  }
  return pt;
}

/* ---------------- primitive self-checks (RFC 8439 / RFC 4231) ---------------- */

async function runSelfTests() {
  const results = [];
  function record(name, ok, detail) {
    results.push({ name, ok, detail: detail || "" });
  }

  /* RFC 8439 §2.3.2 ChaCha20 block function. */
  try {
    const key = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hexToBytes("000000090000004a00000000");
    const block = chacha20Block(key, nonce, 1);
    const expected = "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e" +
                     "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e";
    record("ChaCha20 block — RFC 8439 §2.3.2", bytesToHex(block) === expected);
  } catch (e) { record("ChaCha20 block — RFC 8439 §2.3.2", false, String(e)); }

  /* RFC 8439 §2.4.2 ChaCha20 encryption (keystream XOR). */
  try {
    const key = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hexToBytes("000000000000004a00000000");
    const pt = utf8Encode("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
    const ct = chacha20Xor(key, nonce, 1, pt);
    const expectedPrefix = "6e2e359a2568f98041ba0728dd0d6981";
    record("ChaCha20 encryption — RFC 8439 §2.4.2",
           bytesToHex(ct.slice(0, 16)) === expectedPrefix);
  } catch (e) { record("ChaCha20 encryption — RFC 8439 §2.4.2", false, String(e)); }

  /* RFC 8439 §2.5.2 Poly1305 one-time auth. */
  try {
    const key = hexToBytes("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    const tag = poly1305Tag(key, utf8Encode("Cryptographic Forum Research Group"));
    record("Poly1305 — RFC 8439 §2.5.2",
           bytesToHex(tag) === "a8061dc1305136c6c22b8baf0c0127a9");
  } catch (e) { record("Poly1305 — RFC 8439 §2.5.2", false, String(e)); }

  /* RFC 4231 HMAC-SHA-256 test case 1 (via WebCrypto). */
  try {
    const mac = await hmacSha256(new Uint8Array(20).fill(0x0b), utf8Encode("Hi There"));
    record("HMAC-SHA256 — RFC 4231 case 1",
           bytesToHex(mac) === "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
  } catch (e) { record("HMAC-SHA256 — RFC 4231 case 1", false, String(e)); }

  /* Whisper-1 round-trip + tamper rejection (self-consistency; the full
   * cross-language vector check happens at integration against the
   * Python reference). */
  try {
    const key = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hexToBytes("101112131415161718191a1b1c1d1e1f");
    const pt = utf8Encode("whisper self-test ✓");
    const ad = utf8Encode("selftest");
    const { blob } = await whisperEncrypt(key, nonce, pt, ad);
    const back = await whisperDecrypt(key, nonce, blob, ad);
    record("Whisper-1 round-trip", ctEqual(back, pt));

    const tampered = new Uint8Array(blob);
    tampered[SIV_LEN] ^= 0x01; /* flip one ciphertext bit */
    let rejected = false;
    try { await whisperDecrypt(key, nonce, tampered, ad); }
    catch (e) { rejected = e && e.name === "InvalidTag"; }
    record("Whisper-1 tamper rejection", rejected);
  } catch (e) {
    record("Whisper-1 round-trip", false, String(e));
    record("Whisper-1 tamper rejection", false, String(e));
  }

  return results;
}

/* ---------------- DOM visualiser ---------------- */

function el(id) { return document.getElementById(id); }

function setStatus(text) {
  const s = el("status");
  if (s) s.textContent = text;
}

function showError(id, message) {
  const box = el(id);
  if (!box) return;
  if (message) {
    box.textContent = "⚠ " + message;
    box.hidden = false;
  } else {
    box.textContent = "";
    box.hidden = true;
  }
}

function readInputs() {
  let key, nonce;
  try { key = hexToBytes(el("key-input").value.trim()); }
  catch (e) { throw new Error("Key: " + e.message); }
  try { nonce = hexToBytes(el("nonce-input").value.trim()); }
  catch (e) { throw new Error("Nonce: " + e.message); }
  checkKeyNonce(key, nonce);
  return {
    key,
    nonce,
    plaintext: utf8Encode(el("plaintext-input").value),
    ad: utf8Encode(el("ad-input").value),
  };
}

function stepRow(label, value, note) {
  const dt = document.createElement("dt");
  dt.textContent = label;
  const dd = document.createElement("dd");
  const code = document.createElement("code");
  code.textContent = value;
  dd.appendChild(code);
  if (note) {
    const span = document.createElement("span");
    span.className = "step-note";
    span.textContent = " " + note;
    dd.appendChild(span);
  }
  return [dt, dd];
}

function renderSteps(steps, blob, ptLen) {
  const dl = el("steps-output");
  dl.textContent = "";
  const rows = [
    ["K_siv fingerprint", fingerprint(steps.kSiv), "HMAC(K, \"whisper/v1/siv\"), first 8 bytes shown"],
    ["K_enc fingerprint", fingerprint(steps.kEnc), "HMAC(K, \"whisper/v1/enc\"), first 8 bytes shown"],
    ["K_echo fingerprint", fingerprint(steps.kEcho), "HMAC(K, \"whisper/v1/echo\"), first 8 bytes shown"],
    ["SIV (16 B)", bytesToHex(steps.siv), "binds key + nonce + AD + plaintext"],
    ["Km fingerprint", fingerprint(steps.km), "per-message key HMAC(K_enc, \"msg\"‖SIV‖nonce), first 8 bytes shown"],
    ["poly_key fingerprint", fingerprint(steps.polyKey), "ChaCha20 block counter 0, first 8 bytes shown"],
    ["Keystream (" + ptLen + " B)", ptLen ? bytesToHex(steps.keystream) : "(empty plaintext)", "ChaCha20 counter ≥ 1, nonce = SIV[0:12]"],
    ["Ciphertext (" + steps.ct.length + " B)", steps.ct.length ? bytesToHex(steps.ct) : "(empty)", "PT XOR keystream"],
    ["Echo (16 B)", bytesToHex(steps.echo), "HMAC(K_echo, \"echo\"‖SIV‖nonce‖len(AD)‖AD)[0:16]"],
    ["Poly1305 tag (pre-mask)", bytesToHex(steps.polyTag), "over AD‖pad‖CT‖pad‖len(AD)‖len(CT)"],
    ["Tag (16 B)", bytesToHex(steps.tag), "Poly1305 tag XOR echo"],
    ["Blob = SIV ‖ CT ‖ tag (" + blob.length + " B)", bytesToHex(blob), "nonce is sent/stored separately by the caller"],
  ];
  for (const [label, value, note] of rows) {
    for (const node of stepRow(label, value, note)) dl.appendChild(node);
  }
  el("blob-output").value = bytesToHex(blob);
  el("decrypt-blob-input").value = bytesToHex(blob);
}

async function doEncrypt() {
  showError("input-error", "");
  let inputs;
  try {
    inputs = readInputs();
  } catch (e) {
    showError("input-error", e.message);
    setStatus("Encryption not run: " + e.message);
    return null;
  }
  const { blob, steps } = await whisperEncrypt(
    inputs.key, inputs.nonce, inputs.plaintext, inputs.ad);
  renderSteps(steps, blob, inputs.plaintext.length);
  showError("decrypt-error", "");
  el("decrypt-output").textContent = "";
  setStatus("✓ Encrypted. Blob is " + blob.length + " bytes; copied into the decrypt panel.");
  return { blob, steps, inputs };
}

async function doDecrypt() {
  showError("decrypt-error", "");
  el("decrypt-output").textContent = "";
  let inputs, blob;
  try {
    inputs = readInputs();
    blob = hexToBytes(el("decrypt-blob-input").value.trim());
  } catch (e) {
    showError("decrypt-error", e.message);
    setStatus("Decryption not run: " + e.message);
    return;
  }
  try {
    const pt = await whisperDecrypt(inputs.key, inputs.nonce, blob, inputs.ad);
    el("decrypt-output").textContent = "✓ Decrypted (" + pt.length + " bytes): " + utf8Decode(pt);
    setStatus("✓ Decryption succeeded; both tag and SIV checks passed.");
  } catch (e) {
    if (e && e.name === "InvalidTag") {
      const which = e.check === "length"
        ? "blob is shorter than 32 bytes (SIV + tag)"
        : "the " + e.check.toUpperCase() + " check failed";
      showError("decrypt-error",
        "✗ Rejected — InvalidTag: " + which + ". No plaintext released. " +
        "(A production API would report one undifferentiated error; the demo names the check for teaching.)");
      setStatus("✗ Decryption rejected (InvalidTag, " + e.check + " check).");
    } else {
      showError("decrypt-error", String(e && e.message ? e.message : e));
      setStatus("Decryption error.");
    }
  }
}

async function doTamper() {
  showError("decrypt-error", "");
  let blob;
  try {
    blob = hexToBytes(el("decrypt-blob-input").value.trim());
  } catch (e) {
    showError("decrypt-error", "Blob: " + e.message);
    return;
  }
  if (blob.length < SIV_LEN + TAG_LEN + 1) {
    showError("decrypt-error",
      "Nothing to tamper with: encrypt a non-empty plaintext first so the blob has a ciphertext byte to flip.");
    setStatus("Tamper not run: blob has no ciphertext byte.");
    return;
  }
  const tampered = new Uint8Array(blob);
  tampered[SIV_LEN] ^= 0x01; /* flip the lowest bit of the first CT byte */
  el("decrypt-blob-input").value = bytesToHex(tampered);
  setStatus("Flipped one bit in the first ciphertext byte; attempting decryption…");
  await doDecrypt();
}

async function doReuseDemo() {
  const out = el("reuse-output");
  out.textContent = "";
  let inputs;
  try {
    inputs = readInputs();
  } catch (e) {
    showError("input-error", e.message);
    setStatus("Nonce-reuse demo not run: " + e.message);
    return;
  }
  const ptA = utf8Encode(el("reuse-pt-a").value);
  const ptB = utf8Encode(el("reuse-pt-b").value);
  const a = await whisperEncrypt(inputs.key, inputs.nonce, ptA, inputs.ad);
  const b = await whisperEncrypt(inputs.key, inputs.nonce, ptB, inputs.ad);
  const again = await whisperEncrypt(inputs.key, inputs.nonce, ptA, inputs.ad);

  const sivDiffer = !ctEqual(a.steps.siv, b.steps.siv);
  const ksDiffer = !ctEqual(
    a.steps.keystream.slice(0, Math.min(ptA.length, ptB.length)),
    b.steps.keystream.slice(0, Math.min(ptA.length, ptB.length)));
  const identicalDeterministic = ctEqual(a.blob, again.blob);

  const lines = [
    "Same key, same nonce, same AD — only the plaintext changes.",
    "A: SIV " + bytesToHex(a.steps.siv),
    "B: SIV " + bytesToHex(b.steps.siv),
    (sivDiffer ? "✓" : "✗") + " SIVs " + (sivDiffer ? "differ" : "are IDENTICAL (bug!)") +
      " → different per-message keys, so the keystream is not reused.",
    (ksDiffer ? "✓" : "✗") + " Keystreams " + (ksDiffer ? "differ" : "match (bug!)") +
      " — unlike raw ChaCha20-Poly1305 / AES-GCM nonce reuse, CT_A XOR CT_B does not leak PT_A XOR PT_B.",
    (identicalDeterministic ? "⚠" : "✓") + " Re-encrypting A identically gives " +
      (identicalDeterministic
        ? "the identical blob (deterministic: equality leakage, documented honestly)."
        : "a different blob."),
  ];
  for (const line of lines) {
    const p = document.createElement("p");
    p.textContent = line;
    out.appendChild(p);
  }
  setStatus("Nonce-reuse demo done: SIVs " + (sivDiffer ? "differ" : "match") + ".");
}

function randomHex(nBytes) {
  const buf = new Uint8Array(nBytes);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

async function init() {
  const loading = el("loading");
  try {
    if (!window.crypto || !crypto.subtle) {
      throw new Error("WebCrypto (crypto.subtle) is unavailable — open this page over HTTPS or from localhost/file in a modern browser.");
    }
    el("key-input").value = randomHex(KEY_LEN);
    el("nonce-input").value = randomHex(NONCE_LEN);

    el("generate-key-btn").addEventListener("click", () => {
      el("key-input").value = randomHex(KEY_LEN);
      setStatus("Generated a fresh random 32-byte key.");
    });
    el("generate-nonce-btn").addEventListener("click", () => {
      el("nonce-input").value = randomHex(NONCE_LEN);
      setStatus("Generated a fresh random 16-byte nonce.");
    });
    el("encrypt-btn").addEventListener("click", () => { doEncrypt(); });
    el("decrypt-btn").addEventListener("click", () => { doDecrypt(); });
    el("tamper-btn").addEventListener("click", () => { doTamper(); });
    el("reuse-run-btn").addEventListener("click", () => { doReuseDemo(); });
    el("reuse-toggle").addEventListener("change", (ev) => {
      el("reuse-panel").hidden = !ev.target.checked;
      if (ev.target.checked) doReuseDemo();
    });
    el("copy-blob-btn").addEventListener("click", async () => {
      const text = el("blob-output").value;
      if (!text) { setStatus("Nothing to copy yet — encrypt first."); return; }
      try {
        await navigator.clipboard.writeText(text);
        setStatus("✓ Blob hex copied to clipboard.");
      } catch (e) {
        el("blob-output").select();
        setStatus("Clipboard unavailable; blob text selected for manual copy.");
      }
    });

    /* Primitive self-checks, displayed with text pass/fail (not colour-only). */
    const results = await runSelfTests();
    const list = el("selftest-output");
    list.textContent = "";
    let passed = 0;
    for (const r of results) {
      const li = document.createElement("li");
      li.textContent = (r.ok ? "✓ PASS — " : "✗ FAIL — ") + r.name +
        (r.detail ? " (" + r.detail + ")" : "");
      li.className = r.ok ? "selftest-pass" : "selftest-fail";
      list.appendChild(li);
      if (r.ok) passed++;
    }
    el("selftest-summary").textContent =
      passed + "/" + results.length + " primitive self-checks passed " +
      "(RFC 8439 ChaCha20/Poly1305, RFC 4231 HMAC-SHA256, Whisper-1 round-trip + tamper). " +
      "Full cross-check against the Python reference vectors happens at integration.";

    await doEncrypt();
  } catch (e) {
    showError("input-error", String(e && e.message ? e.message : e));
    setStatus("Initialisation failed: " + (e && e.message ? e.message : e));
  } finally {
    if (loading) loading.hidden = true;
    const app = el("app");
    if (app) app.hidden = false;
  }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
}

/* Node export for headless verification; unused in the browser. */
if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    bytesToHex, hexToBytes, utf8Encode, utf8Decode,
    chacha20Block, chacha20Xor, chacha20Keystream, poly1305Tag,
    hmacSha256, whisperEncrypt, whisperDecrypt, runSelfTests,
    InvalidTagError, KEY_LEN, NONCE_LEN, SIV_LEN, TAG_LEN,
  };
}
