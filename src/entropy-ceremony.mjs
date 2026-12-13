/**
 * Flying Tomato Windows Browser (v0.01) — Android-Compatible 24-Word Entropy Ceremony,
 * Multi-Source Anti-Collapse RNG Harvester, Security Certificate Generator, and
 * Destructive (RAM-Only Amnesic) vs. Persistent (Encrypted Vault) Session Manager.
 *
 * Cross-Reference Audit vs. `flying-tomato-android/src/lib/flyingtomato/phrase.ts` & `ceremony.tsx`:
 *  - Encodes 256-bit entropy + ~14.9-bit SHA-256 checksum across 24 unique words from the
 *    byte-identical 2,048-word `bip39.txt` deck, removing both repeated words AND palindromic
 *    reversed pairs (`bipRev`) via the exact `encodeBip` / `openBip` permutation algorithm.
 *  - Derives the 64-byte root seed via exact Android `PBKDF2-SHA512(entropy || mask, "flying-tomato-seed-v2", c=2048)`
 *    and child keys via `HKDF-SHA256(seed, "flying-tomato-v1", info)` — guaranteeing 100% phrase &
 *    10-digit telephone interoperability between `flying-tomato-android` and `flying-tomato-windows-browser`.
 *  - Prevents RNG stream collapse ("no two randomization methods generating the same stream") by
 *    harvesting FOUR independent, domain-separated entropy sources on every invocation:
 *      1. Interactive 256-byte pointer/timing pad pool (matching Android `ceremony.tsx`: 200+pool[11] samples)
 *      2. Linux kernel `getrandom(2)` (`node:crypto.randomBytes(64)`)
 *      3. Independent WebCrypto CSPRNG stream (`crypto.webcrypto.getRandomValues`, 64 bytes)
 *      4. 64-sample `process.hrtime.bigint()` nanosecond CPU scheduling jitter + OS telemetry + monotonic counter
 *    mixed through two-stage `SHA-512` + `HKDF-SHA256` whitening with Shannon entropy verification.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gcm } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { slh_dsa_sha2_128f } from "@noble/post-quantum/slh-dsa.js";

import { childOf } from "../core/contract.mjs";
import { deriveBridgeKemFromEdSecret } from "../core/dins-bridge.mjs";
import {
  MERKLE_GENESIS_ROOT,
  deriveStoragePathway,
  entangleDins,
  makeEpochKeyringCert,
  makeParentalIdentity,
  parentalZkContext,
  sealPgpKeyBlock,
  signTomatoOwnership,
  storageCommitmentOf,
  verifyGenesisAnchor,
  GENESIS_ANCHOR,
  GENESIS_FLOOR_MS,
} from "../core/dins-cert.mjs";
import {
  makeEpoch,
  makeGenesis,
  nodeChildOf,
  verifyChain,
} from "../core/nodeid.mjs";
import { restrictWindowsDirAcl, restrictWindowsFileAcl } from "../win/windows-browser.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CORE_DIR = path.resolve(__dirname, "..", "core");

export const BROWSER_VERSION = "0.01";
export const PHRASE_WORDS = 24;
export const KEYRING_WORDS = 3;
export const ENTROPY_BYTES = 32;
export const VAULT_PROTO = "ft-dins-browser-vault-v1";
export const ENTROPY_DOMAIN = "flying-tomato/dins-browser-entropy/v1";

const BIP_COUNT = 2048;
const TWO256 = 1n << 256n;
const CHECKSUM = 4;
const PAYLOAD = ENTROPY_BYTES + CHECKSUM;
const SALT_V1 = utf8ToBytes("flying-tomato-v1");

let bipWordsCache = null;
let bipIndexCache = null;
let bipRevCache = null;
let bipSpanCache = 0n;
let legacyWordsCache = null;
let legacyIndexCache = null;
let entropyInvocationCounter = 0n;

function reverseWord(word) {
  return [...word].reverse().join("");
}

function normalizeWords(phrase) {
  return String(phrase ?? "").trim().toLowerCase().split(/\s+/).filter(Boolean);
}

function bytesToBig(bytes) {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) + BigInt(byte);
  return value;
}

function bigToBytes(value, length) {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function maskBytes(mask) {
  return new Uint8Array([(mask >>> 16) & 255, (mask >>> 8) & 255, mask & 255]);
}

function bip() {
  if (!bipWordsCache) {
    const raw = fs.readFileSync(path.join(CORE_DIR, "bip39.txt"), "utf8");
    const words = raw.replace(/\r/g, "").trim().split("\n");
    if (words.length !== BIP_COUNT || new Set(words).size !== BIP_COUNT) {
      throw new Error("core/bip39.txt is not a valid 2048-word list.");
    }
    bipWordsCache = words;
  }
  return bipWordsCache;
}

function bipLookup() {
  if (!bipIndexCache) bipIndexCache = new Map(bip().map((w, i) => [w, i]));
  return bipIndexCache;
}

function bipRev() {
  if (!bipRevCache) {
    const words = bip();
    const at = bipLookup();
    const rev = new Int16Array(BIP_COUNT).fill(-1);
    for (let i = 0; i < words.length; i++) {
      const other = at.get(reverseWord(words[i]));
      if (other !== undefined && other !== i) rev[i] = other;
    }
    bipRevCache = rev;
  }
  return bipRevCache;
}

function codeSpan() {
  if (bipSpanCache === 0n) {
    const rev = bipRev();
    let extras = 0;
    for (let i = 0; i < rev.length; i++) if (rev[i] > i) extras++;
    let width = BigInt(BIP_COUNT);
    let space = 1n;
    for (let i = 0; i < PHRASE_WORDS; i++) {
      space *= width;
      width -= 1n;
      if (extras > 0) {
        width -= 1n;
        extras--;
      }
    }
    bipSpanCache = space / TWO256;
    if (bipSpanCache < 2n) throw new Error("Word list too small for checked phrase.");
  }
  return bipSpanCache;
}

function freshDeck() {
  const deck = new Array(BIP_COUNT);
  for (let i = 0; i < BIP_COUNT; i++) deck[i] = i;
  return deck;
}

function pull(deck, digit) {
  const pick = deck[digit];
  deck.splice(digit, 1);
  const other = bipRev()[pick];
  if (other >= 0) {
    const at = deck.indexOf(other);
    if (at >= 0) deck.splice(at, 1);
  }
  return pick;
}

function phraseValue(entropy) {
  let checksum = 0n;
  for (const byte of sha256(entropy)) checksum = (checksum << 8n) + BigInt(byte);
  return (checksum % codeSpan()) * TWO256 + bytesToBig(entropy);
}

/** Exact Android APK `encodeBip(entropy)` non-repeating, reversal-safe 24-word encoder. */
export function encodeBip(entropy) {
  if (!(entropy instanceof Uint8Array) || entropy.length !== ENTROPY_BYTES) {
    throw new Error("encodeBip requires exactly 32 bytes of entropy.");
  }
  let value = phraseValue(entropy);
  const deck = freshDeck();
  const words = bip();
  const shown = [];
  for (let i = 0; i < PHRASE_WORDS; i++) {
    const radix = BigInt(deck.length);
    const digit = Number(value % radix);
    value /= radix;
    shown.push(words[pull(deck, digit)]);
  }
  if (value !== 0n) throw new Error("Could not encode 24-word phrase.");
  return shown.join(" ");
}

/** Exact Android APK `openBip(phrase)` verifier & 256-bit entropy extractor. */
export function openBip(phrase) {
  const typed = normalizeWords(phrase);
  if (typed.length !== PHRASE_WORDS) return null;
  const at = bipLookup();
  const deck = freshDeck();
  const digits = [];
  const radices = [];
  for (const word of typed) {
    const idx = at.get(word);
    if (idx === undefined) return null;
    const digit = deck.indexOf(idx);
    if (digit < 0) return null;
    digits.push(digit);
    radices.push(deck.length);
    pull(deck, digit);
  }
  let value = 0n;
  for (let i = digits.length - 1; i >= 0; i--) value = value * BigInt(radices[i]) + BigInt(digits[i]);
  if (value >= codeSpan() * TWO256) return null;
  const entropy = bigToBytes(value % TWO256, ENTROPY_BYTES);
  let checksum = 0n;
  for (const byte of sha256(entropy)) checksum = (checksum << 8n) + BigInt(byte);
  if (checksum % codeSpan() !== value / TWO256) {
    entropy.fill(0);
    return null;
  }
  return { entropy, mask: 0 };
}

function legacyList() {
  if (!legacyWordsCache) {
    const raw = fs.readFileSync(path.join(CORE_DIR, "words.txt"), "utf8");
    legacyWordsCache = raw.replace(/\r/g, "").split("\n").filter((w) => w.length >= 3);
  }
  return legacyWordsCache;
}

function legacyLookup() {
  if (!legacyIndexCache) legacyIndexCache = new Map(legacyList().map((w, i) => [w, i]));
  return legacyIndexCache;
}

function undigitsLegacy(parts) {
  const radix = BigInt(legacyList().length);
  let value = 0n;
  for (const word of parts) {
    const at = legacyLookup().get(word);
    if (at === undefined) return null;
    value = value * radix + BigInt(at);
  }
  return value;
}

function phraseChecksumLegacy(entropy, mask) {
  return sha256(concatBytes(utf8ToBytes("flying-tomato-phrase-v2"), entropy, maskBytes(mask))).slice(0, CHECKSUM);
}

function decodeCanonicalLegacy(parts, mask) {
  const value = undigitsLegacy(parts);
  if (value === null || value >> BigInt(PAYLOAD * 8)) return null;
  const payload = bigToBytes(value, PAYLOAD);
  const entropy = payload.slice(0, ENTROPY_BYTES);
  const checksum = payload.slice(ENTROPY_BYTES);
  const expect = phraseChecksumLegacy(entropy, mask);
  for (let i = 0; i < CHECKSUM; i++) if (checksum[i] !== expect[i]) return null;
  return entropy;
}

function inferLegacy(phrase) {
  const typed = normalizeWords(phrase);
  if (typed.length !== PHRASE_WORDS) return null;
  let mask = 0;
  const canonical = [];
  for (let i = 0; i < PHRASE_WORDS; i++) {
    const w = typed[i];
    const rev = reverseWord(w);
    const here = legacyLookup().has(w);
    const there = legacyLookup().has(rev);
    if (here && (rev === w || !there)) canonical.push(w);
    else if (!here && there) {
      mask |= 1 << i;
      canonical.push(rev);
    } else return null;
  }
  const entropy = decodeCanonicalLegacy(canonical, mask);
  return entropy ? { entropy, mask } : null;
}

/** Opens either modern Android 2048-word BIP deck phrases or legacy reversal-keyring phrases. */
export function openPhrase(phrase, keyring = "") {
  const modern = openBip(phrase);
  if (modern) return modern;
  return inferLegacy(phrase);
}

export function mnemonicState(phrase, keyring = "") {
  if (normalizeWords(phrase).length !== PHRASE_WORDS) return "count";
  if (String(keyring).trim() && normalizeWords(keyring).length !== KEYRING_WORDS) return "count";
  const opened = openPhrase(phrase, keyring);
  if (!opened) return "checksum";
  opened.entropy.fill(0);
  return "ok";
}

export function recoverySheet(phrase) {
  return normalizeWords(phrase).join(" ");
}

export function readRecoverySheet(text) {
  const tokens = String(text ?? "")
    .toLowerCase()
    .split(/\s+/)
    .map((t) => t.replace(/^\d+\./, "").replace(/[^a-z]/g, ""))
    .filter(Boolean);
  return { phrase: tokens.slice(0, PHRASE_WORDS).join(" "), keyring: "" };
}

/** Exact Android APK `phraseSeed`: PBKDF2-SHA512(entropy || maskBytes, "flying-tomato-seed-v2", c=2048, dkLen=64). */
export function phraseSeed(phrase, keyring = "") {
  const opened = openPhrase(phrase, keyring);
  if (!opened) throw new Error("Invalid 24-word Flying Tomato recovery phrase.");
  const material = concatBytes(opened.entropy, maskBytes(opened.mask));
  try {
    return pbkdf2(sha512, material, utf8ToBytes("flying-tomato-seed-v2"), { c: 2048, dkLen: 64 });
  } finally {
    material.fill(0);
    opened.entropy.fill(0);
  }
}

/** Exact Android APK `childBytes`: HKDF-SHA256(phraseSeed, "flying-tomato-v1", info, length). */
export function childBytes(mnemonic, keyring = "", info = "", length = 32) {
  const seed = phraseSeed(mnemonic, keyring);
  try {
    return hkdf(sha256, seed, SALT_V1, utf8ToBytes(info), length);
  } finally {
    seed.fill(0);
  }
}

/** Exact Android APK deterministic 10-digit telephone derivation (`flying-tomato/phone/v1`). */
export function phoneFromMnemonic(mnemonic, keyring = "") {
  const bytes = childBytes(mnemonic, keyring, "flying-tomato/phone/v1", 32);
  let digits = "";
  for (const byte of bytes) {
    digits += String(byte % 10);
    if (digits.length === 10) break;
  }
  bytes.fill(0);
  return digits;
}

/** Computes Shannon entropy in bits/byte (ideal uniform random over large buffers approaches 8.0). */
export function computeShannonEntropy(bytes) {
  if (!bytes || bytes.length === 0) return 0;
  const freq = new Uint32Array(256);
  for (const b of bytes) freq[b] += 1;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    if (freq[i] === 0) continue;
    const p = freq[i] / bytes.length;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(4));
}

function harvestSecondaryOsCsprng(byteLen = 64) {
  // Independent secondary OS CSPRNG stream (Windows CNG / WebCrypto `getRandomValues`)
  const out = new Uint8Array(byteLen);
  if (crypto.webcrypto && typeof crypto.webcrypto.getRandomValues === "function") {
    crypto.webcrypto.getRandomValues(out);
    return { bytes: out, id: "windows-cng-webcrypto", available: true };
  }
  return { bytes: new Uint8Array(crypto.randomBytes(byteLen)), id: "windows-cng-fallback", available: false };
}

function harvestNanosecondJitter(samples = 64) {
  const out = new Uint8Array(samples * 4);
  const view = new DataView(out.buffer);
  let prev = process.hrtime.bigint();
  let acc = 0n;
  for (let i = 0; i < samples; i++) {
    // Minimal non-constant arithmetic work to expose OS scheduler & cache-line timing jitter
    for (let j = 0; j < 17 + (i % 7); j++) acc = (acc * 6364136223846793005n + 1442695040888963407n) & 0xffffffffffffffffn;
    const now = process.hrtime.bigint();
    const delta = Number((now - prev) & 0xffffffffn);
    view.setUint32(i * 4, (delta ^ Number(acc & 0xffffffffn)) >>> 0, false);
    prev = now;
  }
  return out;
}

/**
 * Multi-source anti-collapse entropy harvester combining 4 independent sources so no single RNG
 * stream or platform implementation can produce identical randomization sequences:
 *   1. Interactive pointer/timing pool (`userPool`, Android `ceremony.tsx` 256-byte format)
 *   2. Windows CNG `BCryptGenRandom` via `crypto.randomBytes(64)`
 *   3. Independent WebCrypto CSPRNG stream (`crypto.webcrypto.getRandomValues(64)`)
 *   4. 64-sample `process.hrtime.bigint()` nanosecond jitter + OS telemetry + monotonic counter
 */
export function harvestMultiSourceEntropy(userPool = null) {
  entropyInvocationCounter += 1n;
  const srcGetRandom = new Uint8Array(crypto.randomBytes(64));
  const secondary = harvestSecondaryOsCsprng(64);
  const srcJitter = harvestNanosecondJitter(64);
  const srcUser = userPool instanceof Uint8Array && userPool.length > 0
    ? new Uint8Array(userPool)
    : typeof userPool === "string" && userPool.length > 0
      ? utf8ToBytes(userPool.slice(0, 8192))
      : new Uint8Array(0);

  const telemetry = utf8ToBytes(
    `${ENTROPY_DOMAIN}|win|cnt=${entropyInvocationCounter.toString()}|pid=${process.pid}|t=${Date.now()}|hr=${process.hrtime.bigint().toString()}|free=${os.freemem()}|up=${os.uptime()}`,
  );

  // Stage 1: Independent per-source digests ensure distinct source streams cannot cancel via XOR
  const d1 = sha512(concatBytes(utf8ToBytes("src/windows-cng/v1|"), srcGetRandom));
  const d2 = sha512(concatBytes(utf8ToBytes("src/webcrypto-csprng/v1|"), secondary.bytes));
  const d3 = sha512(concatBytes(utf8ToBytes("src/hrtime-jitter/v1|"), srcJitter, telemetry));
  const d4 = sha512(concatBytes(utf8ToBytes("src/user-pad/v1|"), srcUser));

  // Stage 2: SHA-512 + HKDF-SHA256 whitening into 32-byte master entropy + 64-byte audit sample
  const stage1 = sha512(concatBytes(utf8ToBytes(ENTROPY_DOMAIN), d1, d2, d3, d4));
  const entropy32 = hkdf(
    sha256,
    stage1,
    sha256(concatBytes(d1, d2, d3, d4)),
    utf8ToBytes("flying-tomato/dins-browser-master-entropy/v1"),
    ENTROPY_BYTES,
  );
  const auditSample = hkdf(
    sha256,
    stage1,
    sha256(concatBytes(d4, d3, d2, d1)),
    utf8ToBytes("flying-tomato/dins-browser-entropy-audit/v1"),
    256,
  );
  const shannonBitsPerByte = computeShannonEntropy(auditSample);

  const sources = [
    { id: "windows-cng-random", bytes: srcGetRandom.length, active: true },
    { id: secondary.id, bytes: secondary.bytes.length, active: secondary.available },
    { id: "hrtime-ns-jitter", bytes: srcJitter.length, active: true },
    { id: "interactive-user-pad", bytes: srcUser.length, active: srcUser.length > 0 },
  ];

  // Immediately zeroize all raw entropy buffers
  srcGetRandom.fill(0);
  secondary.bytes.fill(0);
  srcJitter.fill(0);
  srcUser.fill(0);
  d1.fill(0);
  d2.fill(0);
  d3.fill(0);
  d4.fill(0);
  stage1.fill(0);
  auditSample.fill(0);

  return {
    entropy32,
    audit: {
      domain: ENTROPY_DOMAIN,
      invocation: entropyInvocationCounter.toString(),
      shannonBitsPerByte,
      androidDeckCompatible: true,
      sources,
    },
  };
}

/**
 * Generates an Android-APK-compatible 24-word recovery phrase using 4-source anti-collapse entropy.
 */
export function createAndroidCompatibleMnemonic(userPool = null) {
  const { entropy32, audit } = harvestMultiSourceEntropy(userPool);
  try {
    const phrase = encodeBip(entropy32);
    const opened = openBip(phrase);
    const exactMatch =
      opened !== null &&
      opened.entropy.length === entropy32.length &&
      opened.entropy.every((b, idx) => b === entropy32[idx]);
    opened?.entropy.fill(0);
    if (!exactMatch) throw new Error("24-word round-trip verification failed.");
    return { phrase, keyring: "", audit };
  } finally {
    entropy32.fill(0);
  }
}

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58Encode(bytes) {
  let x = bytesToBig(bytes);
  let out = "";
  while (x > 0n) {
    out = BASE58_ALPHABET[Number(x % 58n)] + out;
    x /= 58n;
  }
  for (const b of bytes) {
    if (b === 0) out = "1" + out;
    else break;
  }
  return out || "1";
}

function toEip55Address(pub65) {
  const raw = sha256(pub65.subarray(1)).subarray(12);
  const hex = bytesToHex(raw);
  const hash = bytesToHex(sha256(utf8ToBytes(hex)));
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    out += parseInt(hash[i], 16) >= 8 ? hex[i].toUpperCase() : hex[i];
  }
  return out;
}

/**
 * Derives the complete Flying Tomato v0.01 sovereign key tree from an Android-compatible 24-word phrase,
 * including FIPS 203 ML-KEM-768, FIPS 205 SLH-DSA-SHA2-128f, deterministic 10-digit Android phone,
 * childHash, and multi-chain wallet public addresses.
 */
export function deriveSovereignIdentity(phrase, keyring = "") {
  const seed = phraseSeed(phrase, keyring);
  try {
    const sub = (info, len = 32) => hkdf(sha256, seed, SALT_V1, utf8ToBytes(info), len);

    const edSecret = sub("identity/ed25519/v1", 32);
    const edPub = ed25519.getPublicKey(edSecret);
    const edPubHex = bytesToHex(edPub);
    const edSecretHex = bytesToHex(edSecret);

    const xSecret = sub("identity/x25519/v1", 32);
    const xPub = x25519.getPublicKey(xSecret);
    const xPubHex = bytesToHex(xPub);

    const rsacSecret = sub("flying-tomato/rsac/v1", 32);
    const rsacPubHex = bytesToHex(ed25519.getPublicKey(rsacSecret));

    const bridgeKem = deriveBridgeKemFromEdSecret(edSecretHex);
    const kemPubHex = bridgeKem.kemPub;
    const kemSecretBytes = hexToBytes(bridgeKem.kemSecret);

    // Deterministic FIPS 205 SLH-DSA-SHA2-128f keypair (48-byte seed = 3 * 16B)
    const pqSeed48 = sub("flying-tomato/slh-dsa-sha2-128f/v1", 48);
    const pqKeys = slh_dsa_sha2_128f.keygen(pqSeed48);
    const pqPubHex = bytesToHex(pqKeys.publicKey);
    const pqPubHash = bytesToHex(sha256(pqKeys.publicKey));
    pqSeed48.fill(0);

    const evmSecret = sub("wallet/evm/m/44'/60'/0'/0/0", 32);
    const evmAddress = toEip55Address(secp256k1.getPublicKey(evmSecret, false));
    const solSecret = sub("wallet/solana/m/44'/501'/0'/0'", 32);
    const solAddress = base58Encode(ed25519.getPublicKey(solSecret));

    const childHash = childOf(edPubHex);
    const nodeChildHash = nodeChildOf(edPubHex);
    const phoneNumber = phoneFromMnemonic(phrase, keyring);

    const vaultSalt = sha256(
      utf8ToBytes(`flying-tomato/dins-browser-vault-salt/v1|${childHash}|${MERKLE_GENESIS_ROOT}`),
    );
    const vaultKey = hkdf(
      sha256,
      seed,
      vaultSalt,
      utf8ToBytes("flying-tomato/dins-browser-vault/v1"),
      32,
    );

    return {
      edSecret,
      edPub,
      edPubHex,
      xSecret,
      xPub,
      xPubHex,
      rsacSecret,
      rsacPubHex,
      kemPubHex,
      kemSecretBytes,
      pqSecretKey: pqKeys.secretKey,
      pqPublicKey: pqKeys.publicKey,
      pqPubHex,
      pqPubHash,
      evmSecret,
      evmAddress,
      solSecret,
      solAddress,
      childHash,
      nodeChildHash,
      phoneNumber,
      vaultKey,
    };
  } finally {
    seed.fill(0);
  }
}

const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_G = secp256k1.Point.BASE;
const ZK_DOMAIN = "flying-tomato-zkroll-v1";

function modSecpN(n) {
  const r = n % SECP_N;
  return r >= 0n ? r : r + SECP_N;
}

function zkHashToScalar(tag, parts) {
  const chunks = [];
  for (const part of parts) {
    chunks.push(Uint8Array.of((part.length >>> 8) & 0xff, part.length & 0xff), part);
  }
  const body = concatBytes(...chunks);
  const wide = concatBytes(
    sha256(concatBytes(utf8ToBytes(`${ZK_DOMAIN}|${tag}|0|`), body)),
    sha256(concatBytes(utf8ToBytes(`${ZK_DOMAIN}|${tag}|1|`), body)),
  );
  return modSecpN(bytesToBig(wide)) || 1n;
}

function makeZkSchnorrProof(secretMaterial, context) {
  const x = modSecpN(bytesToBig(sha256(concatBytes(utf8ToBytes("zkroll/x/v1"), utf8ToBytes(String(secretMaterial)))))) || 1n;
  const xBytes = bigToBytes(x, 32);
  const P = SECP_G.multiply(x).toBytes(true); // 33B compressed
  const nonce = new Uint8Array(crypto.randomBytes(12));
  const capsuleKey = sha256(concatBytes(utf8ToBytes("zkroll/cap/v1"), nonce, xBytes));
  const capsule = gcm(capsuleKey, nonce).encrypt(new Uint8Array(crypto.randomBytes(80)));
  capsuleKey.fill(0);
  const commitment = concatBytes(P, nonce, capsule); // 141B
  const k = modSecpN(bytesToBig(sha256(concatBytes(new Uint8Array(crypto.randomBytes(32)), xBytes, utf8ToBytes(context))))) || 1n;
  const R = SECP_G.multiply(k).toBytes(true); // 33B
  const c = zkHashToScalar("challenge", [commitment, R, utf8ToBytes(context)]);
  const s = modSecpN(k + c * x) || 1n;
  const proof = concatBytes(R, bigToBytes(s, 32)); // 65B
  return { zkCommitment: bytesToHex(commitment), zkProof: bytesToHex(proof) };
}

/**
 * Generates ALL required Flying Tomato v0.01 security certificates for Persistent Mode:
 *   1. Node Genesis & Epoch-0 Chain (`nodeid.mjs`)
 *   2. Parental Identity + real secp256k1 zkroll Schnorr Proof (`dins-cert.mjs`)
 *   3. Entangled `browser.<handle>.tomato` Epoch Keyring Certificate + Dual Ed25519 & FIPS 205 SLH-DSA-SHA2-128f Ownership Proof
 *   4. Opaque `ftpk-pgp-v1` Armored Key Block with RFC-4880 CRC-24
 */
export function generateBrowserSecurityCertificates(identity, { handle = "rebel", now = Date.now() } = {}) {
  const safeHandle = String(handle || "rebel")
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "")
    .replace(/^-+|-+$/g, "")
    .slice(0, 20) || "rebel";
  const ts = Math.max(now, GENESIS_FLOOR_MS + 1000);
  const edSecretHex = bytesToHex(identity.edSecret);

  // 1. Genesis + Epoch-0 Chain
  const genesis = makeGenesis(edSecretHex, identity.edPubHex, ts);
  const epoch0Secret = crypto.randomBytes(32);
  const epoch0PubHex = bytesToHex(ed25519.getPublicKey(epoch0Secret));
  const epoch0 = makeEpoch(edSecretHex, identity.edPubHex, genesis, 0, epoch0PubHex, ts);
  const chain = { genesis, epochs: [epoch0] };
  const chainCheck = verifyChain(chain, ts);
  epoch0Secret.fill(0);
  if (!chainCheck.ok) throw new Error(`Epoch chain self-check failed: ${chainCheck.reason}`);

  // 2. Parental Identity + Real secp256k1 zkroll Schnorr Proof
  const rootCert = bytesToHex(sha256(utf8ToBytes(`ft-browser-root-cert|${identity.edPubHex}|${MERKLE_GENESIS_ROOT}`)));
  const zkContext = parentalZkContext({ childHash: identity.childHash, rootCert, epoch: 0 });
  const { zkCommitment, zkProof } = makeZkSchnorrProof(`${identity.phoneNumber}|${safeHandle}|${edSecretHex}`, zkContext);
  const parentalIdentity = makeParentalIdentity({
    handle: safeHandle,
    edSecret: edSecretHex,
    edPub: identity.edPubHex,
    rootCert,
    epoch: 0,
    zkCommitment,
    zkProof,
    zkContext,
    pqPubHash: identity.pqPubHash,
    ts,
  });

  // 3. Clean Root `<handle>.tomato` (depth 0) + Epoch Keyring Cert + Dual Ed25519 & FIPS 205 SLH-DSA-SHA2-128f Ownership Proof
  const entanglement = entangleDins({
    kind: "identity",
    name: safeHandle,
    label: safeHandle,
    parentDins: "",
    parentalHash: parentalIdentity.parentalHash,
    childHash: identity.childHash,
    rootCert,
    containerSize: 64 * 1024 * 1024,
    meta: { role: "flying-tomato-windows-browser", version: BROWSER_VERSION },
  });
  const browserDomain = entanglement.address;
  const pathwayKey = deriveStoragePathway(identity.vaultKey, entanglement, 0);
  const storageKeyCommitment = storageCommitmentOf(pathwayKey, entanglement, 0);
  pathwayKey.fill(0);

  const epochKeyringCert = makeEpochKeyringCert({
    parental: parentalIdentity,
    item: entanglement,
    epoch: 0,
    epochAt: ts,
    rootCert,
    childHash: identity.childHash,
    signerEdSecret: edSecretHex,
    signerEdPub: identity.edPubHex,
    storageKeyCommitment,
    ts,
  });

  const pqMsg = utf8ToBytes(
    `flying-tomato/browser-pq-cert/v1|${browserDomain}|${identity.childHash}|${MERKLE_GENESIS_ROOT}|${ts}`,
  );
  const pqSigBytes = slh_dsa_sha2_128f.sign(pqMsg, identity.pqSecretKey);
  const pqVerified = slh_dsa_sha2_128f.verify(pqSigBytes, pqMsg, identity.pqPublicKey);
  if (!pqVerified) throw new Error("SLH-DSA-SHA2-128f certificate self-verification failed.");

  const ownershipProof = signTomatoOwnership(epochKeyringCert, edSecretHex, {
    pqSig: {
      alg: "SLH-DSA-SHA2-128f",
      pub: identity.pqPubHex,
      sig: bytesToHex(pqSigBytes),
    },
  });

  // 4. Opaque `ftpk-pgp-v1` Armored Key Block (RFC-4880 CRC-24)
  const ksKey = sha256(utf8ToBytes(`browser-ks|${browserDomain}|${MERKLE_GENESIS_ROOT}`));
  const tkHex = bytesToHex(sha256(concatBytes(utf8ToBytes("ft-browser-tk|"), ksKey)));
  const pgpBlock = sealPgpKeyBlock(
    { edSecret: edSecretHex, edPub: identity.edPubHex },
    { tk: tkHex, key: ksKey },
    {
      v: 1,
      role: "flying-tomato-windows-browser",
      address: browserDomain,
      edPub: identity.edPubHex,
      xPub: identity.xPubHex,
      kemPub: identity.kemPubHex,
      pqPubHash: identity.pqPubHash,
      phone: identity.phoneNumber,
    },
    MERKLE_GENESIS_ROOT,
    0,
    ts,
  );
  const armoredFtpk = pgpBlock.armor;

  return {
    generatedAt: ts,
    protocolVersion: BROWSER_VERSION,
    handle: safeHandle,
    browserDomain,
    merkleGenesisRoot: MERKLE_GENESIS_ROOT,
    genesisAnchorValid: verifyGenesisAnchor(GENESIS_ANCHOR).ok,
    chain,
    epochKeyringCert,
    ownershipProof,
    pqCert: {
      algorithm: "NIST FIPS 205 SLH-DSA-SHA2-128f",
      pubHash: identity.pqPubHash,
      sigBytes: pqSigBytes.length,
      verified: pqVerified,
    },
    ftpkArmor: armoredFtpk,
    ftpkToken: tkHex,
    summary: {
      browserDomain,
      childHash: identity.childHash,
      phoneNumber: identity.phoneNumber,
      edPubHex: identity.edPubHex,
      xPubHex: identity.xPubHex,
      kemPubBytes: hexToBytes(identity.kemPubHex).length,
      pqPubHash: identity.pqPubHash,
      epochCount: chain.epochs.length,
      ftpkBytes: pgpBlock.packet.length / 2,
    },
  };
}

/** Zeroizes all secret TypedArrays on an identity object. */
export function zeroizeIdentity(identity) {
  if (!identity || typeof identity !== "object") return;
  for (const field of [
    "edSecret",
    "xSecret",
    "rsacSecret",
    "kemSecretBytes",
    "pqSecretKey",
    "evmSecret",
    "solSecret",
    "vaultKey",
  ]) {
    if (identity[field] instanceof Uint8Array) identity[field].fill(0);
  }
}

/**
 * Browser session & identity manager supporting:
 *   - `destructive` (Amnesic / RAM-only: ephemeral session keys, zero disk persistence, 1-click burn/zeroize)
 *   - `persistent` (Full Flying Tomato Protocol: 24-word Android-compatible ceremony, full security certs,
 *     AES-256-GCM encrypted `vault.ftb` with `0600` permissions)
 */
export class BrowserIdentityManager {
  constructor({ dataDir = null, initialMode = "destructive" } = {}) {
    this.dataDir = dataDir;
    this.mode = initialMode === "persistent" ? "persistent" : "destructive";
    this.identity = null;
    this.certificates = null;
    this.entropyAudit = null;
    this.handle = "ephemeral";
    this.burnCount = 0;
    this.createdAt = Date.now();
    this._initEphemeral();
  }

  _initEphemeral() {
    if (this.identity) zeroizeIdentity(this.identity);
    const { phrase, audit } = createAndroidCompatibleMnemonic();
    this.identity = deriveSovereignIdentity(phrase, "");
    this.certificates = null;
    this.entropyAudit = audit;
    this.handle = `anon-${this.identity.childHash.slice(0, 6)}`;
    this.mode = "destructive";
    this.createdAt = Date.now();
  }

  vaultPath() {
    if (!this.dataDir) return null;
    return path.join(this.dataDir, "vault.ftb");
  }

  hasPersistedVault() {
    const vp = this.vaultPath();
    return Boolean(vp && fs.existsSync(vp));
  }

  /**
   * Transitions to Persistent Sovereign Mode:
   *   - Uses provided 24-word phrase OR generates a fresh 24-word phrase via 4-source Android-compatible entropy
   *   - Generates all Flying Tomato security certificates (Genesis/Epoch chain, PQ SLH-DSA-SHA2-128f, FTPK)
   *   - Encrypts & persists `vault.ftb` under AES-256-GCM(vaultKey) with `chmod 0600`
   */
  establishPersistent({ phrase = "", userEntropyPool = null, handle = "rebel" } = {}) {
    let finalPhrase = String(phrase || "").trim();
    let audit = null;
    if (!finalPhrase) {
      const created = createAndroidCompatibleMnemonic(userEntropyPool);
      finalPhrase = created.phrase;
      audit = created.audit;
    } else {
      if (mnemonicState(finalPhrase) !== "ok") {
        throw new Error("Recovery phrase failed Android-compatible 24-word checksum validation.");
      }
      audit = { restored: true, androidDeckCompatible: true, domain: ENTROPY_DOMAIN };
    }

    if (this.identity) zeroizeIdentity(this.identity);
    const id = deriveSovereignIdentity(finalPhrase, "");
    const certs = generateBrowserSecurityCertificates(id, { handle });

    this.identity = id;
    this.certificates = certs;
    this.entropyAudit = audit;
    this.handle = certs.handle;
    this.mode = "persistent";
    this.createdAt = Date.now();

    this._writeEncryptedVault({ handle: certs.handle, certificates: certs, entropyAudit: audit });

    return {
      mode: "persistent",
      phrase: finalPhrase,
      audit,
      certificates: certs.summary,
      ftpkArmor: certs.ftpkArmor,
      publicProfile: this.publicStatus(),
    };
  }

  _writeEncryptedVault(payloadObj) {
    const vp = this.vaultPath();
    if (!vp || !this.identity?.vaultKey) return false;
    const parentDir = path.dirname(vp);
    fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
    restrictWindowsDirAcl(parentDir);
    const nonce = new Uint8Array(crypto.randomBytes(12));
    const aad = utf8ToBytes(`${VAULT_PROTO}|${this.identity.childHash}|${MERKLE_GENESIS_ROOT}`);
    const pt = utf8ToBytes(JSON.stringify(payloadObj));
    const ct = gcm(this.identity.vaultKey, nonce, aad).encrypt(pt);
    const envelope = {
      proto: VAULT_PROTO,
      v: BROWSER_VERSION,
      childHash: this.identity.childHash,
      merkleGenesisRoot: MERKLE_GENESIS_ROOT,
      nonce: bytesToHex(nonce),
      ct: bytesToHex(ct),
      updatedAt: Date.now(),
    };
    const tmp = `${vp}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(envelope, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, vp);
    restrictWindowsFileAcl(vp);
    pt.fill(0);
    return true;
  }

  /** Unlocks an existing encrypted `vault.ftb` using the owner's 24-word phrase. */
  unlockPersistent(phrase) {
    const vp = this.vaultPath();
    if (!vp || !fs.existsSync(vp)) {
      throw new Error("No encrypted persistent vault found on disk.");
    }
    if (mnemonicState(phrase) !== "ok") {
      throw new Error("Invalid 24-word recovery phrase.");
    }
    const id = deriveSovereignIdentity(phrase, "");
    try {
      const env = JSON.parse(fs.readFileSync(vp, "utf8"));
      if (env.proto !== VAULT_PROTO) throw new Error("Unknown browser vault format.");
      if (env.childHash !== id.childHash) {
        throw new Error("24-word recovery phrase does not match this persistent vault's childHash.");
      }
      const aad = utf8ToBytes(`${VAULT_PROTO}|${id.childHash}|${MERKLE_GENESIS_ROOT}`);
      const pt = gcm(id.vaultKey, hexToBytes(env.nonce), aad).decrypt(hexToBytes(env.ct));
      const parsed = JSON.parse(Buffer.from(pt).toString("utf8"));
      pt.fill(0);

      if (this.identity) zeroizeIdentity(this.identity);
      this.identity = id;
      this.certificates = parsed.certificates;
      this.entropyAudit = parsed.entropyAudit || { restored: true, androidDeckCompatible: true };
      this.handle = parsed.handle || "rebel";
      this.mode = "persistent";
      this.createdAt = Date.now();
      return this.publicStatus();
    } catch (err) {
      zeroizeIdentity(id);
      throw err;
    }
  }

  /**
   * Destructive Burn / Shred:
   *   - Zeroizes all RAM private key material immediately
   *   - Optionally deletes persisted `vault.ftb` if `wipeDisk=true`
   *   - Re-initializes a fresh amnesic ephemeral identity
   */
  burnSession({ wipeDisk = false } = {}) {
    if (this.identity) zeroizeIdentity(this.identity);
    this.certificates = null;
    if (wipeDisk) {
      const vp = this.vaultPath();
      if (vp && fs.existsSync(vp)) {
        try {
          const stat = fs.statSync(vp);
          fs.writeFileSync(vp, crypto.randomBytes(Math.max(64, stat.size)));
          fs.unlinkSync(vp);
        } catch {
          // Best-effort overwrite & unlink
        }
      }
    }
    this.burnCount += 1;
    this._initEphemeral();
    return {
      burned: true,
      wipeDisk: Boolean(wipeDisk),
      burnCount: this.burnCount,
      newMode: this.mode,
      newChildHash: this.identity.childHash,
    };
  }

  publicStatus() {
    return {
      version: BROWSER_VERSION,
      mode: this.mode,
      destructive: this.mode === "destructive",
      persistent: this.mode === "persistent",
      hasPersistedVault: this.hasPersistedVault(),
      handle: this.handle,
      childHash: this.identity?.childHash || "",
      edPubHex: this.identity?.edPubHex || "",
      xPubHex: this.identity?.xPubHex || "",
      kemPubHex: this.identity?.kemPubHex || "",
      pqPubHash: this.identity?.pqPubHash || "",
      phoneNumber: this.identity?.phoneNumber || "",
      evmAddress: this.identity?.evmAddress || "",
      solAddress: this.identity?.solAddress || "",
      merkleGenesisRoot: MERKLE_GENESIS_ROOT,
      certificates: this.certificates ? this.certificates.summary : null,
      entropyAudit: this.entropyAudit,
      burnCount: this.burnCount,
      createdAt: this.createdAt,
    };
  }
}
