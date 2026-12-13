/**
 * DINS Debian Linux Browser (v0.01) — Embedded Cryptographic Zero-Knowledge Gopher Crawler
 * & Next-Gen Autonomous Search Engine (Zero Google / Zero Centralized Search APIs).
 *
 * Protocol: `ft-zk-gopher-v1`
 *
 * Ranking Architecture (100% Local & Federated — Zero External Search Engines):
 *   1. BM25F Multi-Field Lexical Scoring (title 4.0x, domain 3.5x, headings 2.5x, inbound anchors 2.5x,
 *      gopher selector/path 2.0x, body 1.0x) with Porter-style suffix stemming & stop-word filtering.
 *   2. Exact Phrase & Proximity Window Boost (quoted `"exact phrase"` matching + minimum-span proximity).
 *   3. Local 128-Dim Semantic Vector Cosine Similarity (L2-normalized TF-IDF random-projection hash).
 *   4. Cryptographically-Weighted Iterative PageRank (d = 0.85, 25 iterations) + HITS (Hubs & Authorities,
 *      15 iterations) over the crawled `.tomato` + clearnet hyperlink/gophermap graph, weighted by:
 *        - FIPS 205 `SLH-DSA-SHA2-128f` + Leaf-0 `MERKLE_GENESIS_ROOT` `.tomato` DINS verification
 *        - Live TLS 1.3 + `X25519MLKEM768` certificate trust score on clearnet pages
 *   5. 64-Bit SimHash Near-Duplicate Deduplication (Hamming distance <= 3 collapses spam mirrors).
 *   6. Zero-Knowledge Blinded Inverted-Index Shards (`HMAC-SHA256` blinded term tokens sealed in
 *      AES-256-GCM + `RS(4,2)` 512-byte Data Swarm cells — zero plaintext keywords exposed to relays!).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { gcm } from "@noble/ciphers/aes.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { MERKLE_GENESIS_ROOT } from "../core/dins-cert.mjs";
import { recover as recoverSwarm, stripe as stripeSwarm } from "../core/swarm.mjs";

export const ZK_GOPHER_PROTO = "ft-zk-gopher-v1";
export const SEMANTIC_DIMS = 128;

const STOP_WORDS = new Set([
  "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "have",
  "in", "is", "it", "its", "of", "on", "or", "that", "the", "this", "to", "was",
  "were", "will", "with", "into", "over", "via", "your", "our", "all", "can",
]);

const FIELD_WEIGHTS = Object.freeze({
  title: 4.0,
  domain: 3.5,
  headings: 2.5,
  anchors: 2.5,
  selector: 2.0,
  body: 1.0,
});

const FIELD_B = Object.freeze({
  title: 0.45,
  domain: 0.25,
  headings: 0.5,
  anchors: 0.4,
  selector: 0.3,
  body: 0.75,
});

/** Lightweight deterministic Porter-style English suffix stemmer (zero dependencies). */
export function stemWord(raw) {
  let w = String(raw || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  if (w.length <= 3) return w;
  if (w.endsWith("ies") && w.length > 4) w = w.slice(0, -3) + "y";
  else if (w.endsWith("sses") && w.length > 5) w = w.slice(0, -2);
  else if (w.endsWith("s") && !w.endsWith("ss") && !w.endsWith("us") && w.length > 4) w = w.slice(0, -1);

  if (w.endsWith("ational") && w.length > 8) w = w.slice(0, -5) + "e";
  else if (w.endsWith("ization") && w.length > 8) w = w.slice(0, -5) + "e";
  else if (w.endsWith("ments") && w.length > 6) w = w.slice(0, -5);
  else if (w.endsWith("ment") && w.length > 6) w = w.slice(0, -4);
  else if (w.endsWith("ness") && w.length > 6) w = w.slice(0, -4);
  else if (w.endsWith("ing") && w.length > 5) w = w.slice(0, -3);
  else if (w.endsWith("ed") && w.length > 4) w = w.slice(0, -2);
  else if (w.endsWith("ly") && w.length > 4) w = w.slice(0, -2);

  // Strip trailing doubled consonant after -ing/-ed (e.g. "routing" -> "rout", "running" -> "run")
  if (w.length > 3 && /([bcdfghjklmnpqrstvwxz])\1$/.test(w)) {
    w = w.slice(0, -1);
  }
  return w;
}

/** Tokenizes text into normalized, stemmed terms (optionally preserving stop words for phrase checks). */
export function tokenize(text, { keepStopWords = false } = {}) {
  const raw = String(text || "")
    .toLowerCase()
    .replace(/https?:\/\/|dins:\/\/|gopher:\/\//g, " ")
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length >= 2);
  const out = [];
  for (const t of raw) {
    if (!keepStopWords && STOP_WORDS.has(t)) continue;
    const s = stemWord(t);
    if (s.length >= 2) out.push(s);
  }
  return out;
}

/**
 * Cryptographic Zero-Knowledge blinded keyword token:
 *   `HMAC-SHA256(indexSaltBytes, "ft-zk-gopher-term-v1|" + stemmedTerm)`
 * Relays storing federated index shards see only 32-byte blinded tokens, never plaintext search terms.
 */
export function blindKeywordToken(term, saltHex = MERKLE_GENESIS_ROOT) {
  const stemmed = stemWord(term);
  const key = typeof saltHex === "string" && /^[0-9a-f]{64}$/i.test(saltHex)
    ? hexToBytes(saltHex)
    : sha256(utf8ToBytes(String(saltHex || MERKLE_GENESIS_ROOT)));
  return bytesToHex(hmac(sha256, key, utf8ToBytes(`ft-zk-gopher-term-v1|${stemmed}`)));
}

/** Computes a deterministic 64-bit SimHash fingerprint (hex string) for near-duplicate spam collapsing. */
export function computeSimHash(text) {
  const tokens = tokenize(text);
  const acc = new Float64Array(64);
  if (tokens.length === 0) return "0000000000000000";

  // Include unigrams + bigrams for strong structural sensitivity
  const features = [];
  for (let i = 0; i < tokens.length; i++) {
    features.push({ f: tokens[i], w: 1.0 });
    if (i + 1 < tokens.length) features.push({ f: `${tokens[i]}_${tokens[i + 1]}`, w: 1.4 });
  }

  for (const { f, w } of features) {
    const h = sha256(utf8ToBytes(`simhash|${f}`));
    for (let bit = 0; bit < 64; bit++) {
      const byteVal = h[bit >> 3];
      const set = (byteVal & (1 << (bit & 7))) !== 0;
      acc[bit] += set ? w : -w;
    }
  }

  let out = 0n;
  for (let bit = 0; bit < 64; bit++) {
    if (acc[bit] > 0) out |= 1n << BigInt(bit);
  }
  return out.toString(16).padStart(16, "0");
}

/** Hamming distance between two 64-bit SimHash hex strings. */
export function hammingDistance64(hexA, hexB) {
  let x = BigInt(`0x${hexA || "0"}`) ^ BigInt(`0x${hexB || "0"}`);
  let count = 0;
  while (x > 0n) {
    x &= x - 1n;
    count += 1;
  }
  return count;
}

/**
 * Deterministic 128-dimensional L2-normalized semantic random-projection vector over unigrams + bigrams.
 * Captures conceptual overlap locally without any cloud embedding API or Google service.
 */
export function computeSemanticVector(text, idfMap = null) {
  const tokens = tokenize(text);
  const vec = new Float32Array(SEMANTIC_DIMS);
  if (tokens.length === 0) return vec;

  const tf = new Map();
  for (let i = 0; i < tokens.length; i++) {
    const u = tokens[i];
    tf.set(u, (tf.get(u) || 0) + 1);
    if (i + 1 < tokens.length) {
      const bg = `${u}_${tokens[i + 1]}`;
      tf.set(bg, (tf.get(bg) || 0) + 1.25);
    }
  }

  for (const [feat, count] of tf.entries()) {
    const idf = idfMap ? (idfMap.get(feat) || 1.2) : 1.0;
    const weight = (1 + Math.log(count)) * idf;
    const h = sha256(utf8ToBytes(`semvec|${feat}`));
    // Project each feature into 4 sparse signed coordinates (Johnson-Lindenstrauss style)
    for (let k = 0; k < 4; k++) {
      const idx = h[k * 2] % SEMANTIC_DIMS;
      const sign = (h[k * 2 + 1] & 1) === 0 ? 1 : -1;
      vec[idx] += sign * weight;
    }
  }

  let norm = 0;
  for (let i = 0; i < SEMANTIC_DIMS; i++) norm += vec[i] * vec[i];
  norm = Math.sqrt(norm);
  if (norm > 1e-9) {
    for (let i = 0; i < SEMANTIC_DIMS; i++) vec[i] /= norm;
  }
  return vec;
}

export function cosineSimilarity(vecA, vecB) {
  if (!vecA || !vecB || vecA.length !== vecB.length) return 0;
  let dot = 0;
  for (let i = 0; i < vecA.length; i++) dot += vecA[i] * vecB[i];
  return Math.max(0, Math.min(1, dot));
}

/**
 * Parses rich search queries supporting:
 *   - `"exact phrase"`
 *   - `-excluded`
 *   - `site:*.tomato` or `site:example.org`
 *   - `scope:dins|clearnet|gopher|all`
 *   - `pq:only` / `tls:pq`
 */
export function parseSearchQuery(rawQuery) {
  let q = String(rawQuery || "").trim();
  const phrases = [];
  const excluded = [];
  let siteFilter = "";
  let scopeFilter = "all";
  let pqOnly = false;
  let tlsPqOnly = false;

  q = q.replace(/"([^"]+)"/g, (_, inner) => {
    const clean = inner.trim().toLowerCase();
    if (clean) phrases.push(clean);
    return " ";
  });

  const residual = [];
  for (const part of q.split(/\s+/).filter(Boolean)) {
    const low = part.toLowerCase();
    if (low.startsWith("site:")) {
      siteFilter = low.slice(5).replace(/^\*\./, "");
    } else if (low.startsWith("scope:")) {
      const s = low.slice(6);
      if (["all", "dins", "tomato", "clearnet", "gopher"].includes(s)) {
        scopeFilter = s === "tomato" ? "dins" : s;
      }
    } else if (low === "pq:only" || low === "pq:true") {
      pqOnly = true;
    } else if (low === "tls:pq" || low === "tls:mlkem") {
      tlsPqOnly = true;
    } else if (low.startsWith("-") && low.length > 2) {
      const s = stemWord(low.slice(1));
      if (s) excluded.push(s);
    } else {
      residual.push(part);
    }
  }

  const terms = tokenize([...residual, ...phrases].join(" "));
  return {
    raw: String(rawQuery || "").trim(),
    terms: [...new Set(terms)],
    phrases,
    excluded: [...new Set(excluded)],
    siteFilter,
    scopeFilter,
    pqOnly,
    tlsPqOnly,
  };
}

function buildKwicSnippet(bodyText, queryTerms, phrases = []) {
  const text = String(bodyText || "").replace(/\s+/g, " ").trim();
  if (!text) return "";
  const lower = text.toLowerCase();
  let bestPos = -1;
  for (const ph of phrases) {
    const idx = lower.indexOf(ph);
    if (idx >= 0) {
      bestPos = idx;
      break;
    }
  }
  if (bestPos < 0) {
    for (const term of queryTerms) {
      const idx = lower.indexOf(term);
      if (idx >= 0) {
        bestPos = idx;
        break;
      }
    }
  }
  if (bestPos < 0) return text.slice(0, 210) + (text.length > 210 ? "…" : "");
  const start = Math.max(0, bestPos - 65);
  const end = Math.min(text.length, start + 220);
  const prefix = start > 0 ? "…" : "";
  const suffix = end < text.length ? "…" : "";
  return `${prefix}${text.slice(start, end).trim()}${suffix}`;
}

function computeCryptoTrustPrior(doc) {
  if (doc.network === "dins") {
    let trust = 0.65;
    if (doc.cryptoProof?.merkleLeaf0Anchored) trust += 0.15;
    if (doc.cryptoProof?.pqCertified) trust += 0.20;
    return Math.min(1.0, trust);
  }
  // Clearnet page scored strictly by live Exit-Relay TLS inspection
  if (doc.tls && typeof doc.tls.trustScore === "number") {
    return Math.max(0.15, Math.min(0.95, doc.tls.trustScore / 100));
  }
  return 0.35;
}

/**
 * Embedded Cryptographic Zero-Knowledge Gopher Search Engine & Crawler.
 * Maintains both a fast local inverted index (for sub-millisecond ranking) and a parallel
 * blinded-token inverted index (for zero-knowledge RS(4,2) swarm shard sharing).
 */
export class ZkGopherSearchEngine {
  constructor({ indexSaltHex = MERKLE_GENESIS_ROOT, dataDir = null, persistent = false } = {}) {
    this.indexSaltHex = indexSaltHex;
    this.dataDir = dataDir;
    this.persistent = Boolean(persistent);
    this.docs = new Map(); // canonicalUrl -> DocumentRecord
    this.inverted = new Map(); // stemmedTerm -> Map(url -> fieldCounts)
    this.blindedInverted = new Map(); // blindTokenHex -> Set(docIdHash)
    this.inboundAnchors = new Map(); // targetUrl -> Set(anchorText)
    this.pageRank = new Map(); // url -> float
    this.hitsAuth = new Map(); // url -> float
    this.hitsHub = new Map(); // url -> float
    this.graphDirty = true;
    this.crawlLog = [];
  }

  /** Indexes or updates a document (`.tomato` DINS site, Gophermap, or clearnet Exit-Relay page). */
  indexDocument(input) {
    const url = String(input?.url || "").trim();
    if (!url) throw new Error("Document URL is required for indexing.");
    const host = String(input.host || "").toLowerCase();
    const isDins = input.network === "dins" || host.endsWith(".tomato") || url.startsWith("dins://");
    const network = isDins ? "dins" : "clearnet";
    const docType = input.docType || (url.startsWith("gopher://") ? "gopher" : "page");
    const docIdHash = bytesToHex(sha256(utf8ToBytes(`zk-gopher-doc|${url}`)));

    // Remove stale postings if re-indexing
    if (this.docs.has(url)) this._removePostings(url);

    const title = String(input.title || host || url).slice(0, 220);
    const headingsText = Array.isArray(input.headings) ? input.headings.join(" ") : String(input.headings || "");
    const selectorText = String(input.selector || "");
    const bodyText = String(input.body || input.plainText || "").slice(0, 65_536);
    const links = Array.isArray(input.links) ? input.links.slice(0, 120) : [];

    // Accumulate inbound anchor text for linked targets
    for (const lnk of links) {
      if (!lnk?.url) continue;
      if (!this.inboundAnchors.has(lnk.url)) this.inboundAnchors.set(lnk.url, new Set());
      if (lnk.anchor) this.inboundAnchors.get(lnk.url).add(String(lnk.anchor).slice(0, 120));
    }
    const anchorText = this.inboundAnchors.has(url) ? [...this.inboundAnchors.get(url)].join(" ") : "";

    const fields = {
      title: tokenize(title),
      domain: tokenize(host.replace(/\./g, " ")),
      headings: tokenize(headingsText),
      anchors: tokenize(anchorText),
      selector: tokenize(selectorText),
      body: tokenize(bodyText),
    };

    const fieldLengths = {};
    const termFieldCounts = new Map(); // stemmedTerm -> { title, domain, headings, anchors, selector, body }
    for (const [fname, toks] of Object.entries(fields)) {
      fieldLengths[fname] = toks.length;
      for (const tok of toks) {
        let entry = termFieldCounts.get(tok);
        if (!entry) {
          entry = { title: 0, domain: 0, headings: 0, anchors: 0, selector: 0, body: 0 };
          termFieldCounts.set(tok, entry);
        }
        entry[fname] += 1;
      }
    }

    // Build local inverted index + zero-knowledge blinded inverted index
    const blindedTerms = [];
    for (const [term, counts] of termFieldCounts.entries()) {
      let postings = this.inverted.get(term);
      if (!postings) {
        postings = new Map();
        this.inverted.set(term, postings);
      }
      postings.set(url, counts);

      const bTok = blindKeywordToken(term, this.indexSaltHex);
      blindedTerms.push(bTok);
      let bSet = this.blindedInverted.get(bTok);
      if (!bSet) {
        bSet = new Set();
        this.blindedInverted.set(bTok, bSet);
      }
      bSet.add(docIdHash);
    }

    const fullTextForHash = `${title} ${headingsText} ${bodyText}`;
    const simHash = computeSimHash(fullTextForHash);
    const semanticVector = computeSemanticVector(`${title} ${title} ${headingsText} ${bodyText}`);

    const record = {
      url,
      docIdHash,
      host,
      network,
      docType,
      title,
      description: String(input.description || "").slice(0, 320),
      headings: Array.isArray(input.headings) ? input.headings.slice(0, 16) : [],
      selector: selectorText,
      body: bodyText,
      bodyLower: `${title} ${headingsText} ${bodyText}`.toLowerCase(),
      links,
      fieldLengths,
      termCount: termFieldCounts.size,
      blindedTermCount: blindedTerms.length,
      simHash,
      semanticVector,
      cryptoProof: input.cryptoProof || null,
      tls: input.tls || null,
      dinsTk: input.dinsTk ? String(input.dinsTk).toLowerCase() : null,
      visibility: input.visibility === "private" ? "private" : "public",
      crawledAt: input.crawledAt || Date.now(),
    };
    record.cryptoTrustPrior = computeCryptoTrustPrior(record);

    this.docs.set(url, record);
    this.graphDirty = true;
    return {
      url,
      docIdHash,
      network,
      docType,
      simHash,
      termCount: record.termCount,
      cryptoTrustPrior: Number(record.cryptoTrustPrior.toFixed(3)),
    };
  }

  /** Removes a document from local + blinded inverted indexes by canonical URL. */
  removeDocument(url) {
    const clean = String(url || "").trim();
    if (!clean || !this.docs.has(clean)) return false;
    this._removePostings(clean);
    return true;
  }

  /** Removes all indexed `.tomato` documents bound to a blinded DINS token `tk` (e.g. on Public -> Private switch). */
  removeByDinsTk(tk) {
    const cleanTk = String(tk || "").trim().toLowerCase();
    if (!cleanTk) return 0;
    const toRemove = [];
    for (const [url, rec] of this.docs.entries()) {
      if (rec.dinsTk === cleanTk || rec.cryptoProof?.blindedToken === cleanTk) {
        toRemove.push(url);
      }
    }
    for (const url of toRemove) this._removePostings(url);
    return toRemove.length;
  }

  _removePostings(url) {
    const old = this.docs.get(url);
    if (!old) return;
    for (const [term, postings] of this.inverted.entries()) {
      postings.delete(url);
      if (postings.size === 0) this.inverted.delete(term);
    }
    for (const [bTok, set] of this.blindedInverted.entries()) {
      set.delete(old.docIdHash);
      if (set.size === 0) this.blindedInverted.delete(bTok);
    }
    this.docs.delete(url);
    this.graphDirty = true;
  }

  /**
   * Computes Cryptographically-Weighted Personalized PageRank (d = 0.85, 25 rounds)
   * AND HITS (Hubs & Authorities, 15 rounds) across the entire crawled link graph.
   */
  recomputeLinkAuthority() {
    const urls = [...this.docs.keys()];
    const N = urls.length;
    this.pageRank.clear();
    this.hitsAuth.clear();
    this.hitsHub.clear();
    if (N === 0) {
      this.graphDirty = false;
      return;
    }

    const urlSet = new Set(urls);
    const outLinks = new Map();
    const inLinks = new Map();
    for (const u of urls) {
      outLinks.set(u, []);
      inLinks.set(u, []);
    }
    for (const [u, doc] of this.docs.entries()) {
      const seen = new Set();
      for (const lnk of doc.links) {
        const target = lnk?.url;
        if (target && target !== u && urlSet.has(target) && !seen.has(target)) {
          seen.add(target);
          outLinks.get(u).push(target);
          inLinks.get(target).push(u);
        }
      }
    }

    // Cryptographic trust teleportation distribution (weighted by PQ .tomato & TLS 1.3 trust)
    let priorSum = 0;
    const prior = new Map();
    for (const u of urls) {
      const p = Math.max(0.05, this.docs.get(u).cryptoTrustPrior || 0.35);
      prior.set(u, p);
      priorSum += p;
    }
    for (const u of urls) prior.set(u, prior.get(u) / priorSum);

    // 1. Iterative Personalized PageRank (25 iterations)
    const d = 0.85;
    let pr = new Map(urls.map((u) => [u, prior.get(u)]));
    for (let iter = 0; iter < 25; iter++) {
      let dangling = 0;
      for (const u of urls) if (outLinks.get(u).length === 0) dangling += pr.get(u);
      const next = new Map();
      for (const u of urls) {
        let incoming = 0;
        for (const src of inLinks.get(u)) {
          incoming += pr.get(src) / outLinks.get(src).length;
        }
        next.set(u, (1 - d) * prior.get(u) + d * (incoming + dangling * prior.get(u)));
      }
      pr = next;
    }

    // Normalize PageRank to [0..1]
    let maxPr = 1e-9;
    for (const v of pr.values()) if (v > maxPr) maxPr = v;
    for (const [u, v] of pr.entries()) this.pageRank.set(u, v / maxPr);

    // 2. Iterative HITS (Hubs & Authorities, 15 iterations)
    let auth = new Map(urls.map((u) => [u, prior.get(u)]));
    let hub = new Map(urls.map((u) => [u, 1 / Math.sqrt(N)]));
    for (let iter = 0; iter < 15; iter++) {
      const nextAuth = new Map();
      let authNorm = 0;
      for (const u of urls) {
        let sum = prior.get(u) * 0.25;
        for (const src of inLinks.get(u)) sum += hub.get(src);
        nextAuth.set(u, sum);
        authNorm += sum * sum;
      }
      authNorm = Math.sqrt(authNorm) || 1;
      for (const u of urls) nextAuth.set(u, nextAuth.get(u) / authNorm);

      const nextHub = new Map();
      let hubNorm = 0;
      for (const u of urls) {
        let sum = 0.1;
        for (const dst of outLinks.get(u)) sum += nextAuth.get(dst);
        nextHub.set(u, sum);
        hubNorm += sum * sum;
      }
      hubNorm = Math.sqrt(hubNorm) || 1;
      for (const u of urls) nextHub.set(u, nextHub.get(u) / hubNorm);

      auth = nextAuth;
      hub = nextHub;
    }

    let maxAuth = 1e-9;
    for (const v of auth.values()) if (v > maxAuth) maxAuth = v;
    let maxHub = 1e-9;
    for (const v of hub.values()) if (v > maxHub) maxHub = v;
    for (const u of urls) {
      this.hitsAuth.set(u, auth.get(u) / maxAuth);
      this.hitsHub.set(u, hub.get(u) / maxHub);
    }

    this.graphDirty = false;
  }

  _averageFieldLengths() {
    const N = Math.max(1, this.docs.size);
    const avg = { title: 0, domain: 0, headings: 0, anchors: 0, selector: 0, body: 0 };
    for (const doc of this.docs.values()) {
      for (const k of Object.keys(avg)) avg[k] += doc.fieldLengths[k] || 0;
    }
    for (const k of Object.keys(avg)) avg[k] = Math.max(1, avg[k] / N);
    return avg;
  }

  /**
   * Executes a multi-signal autonomous search across indexed `.tomato` DINS domains, Gopher selectors,
   * and Exit-Relay clearnet pages — zero Google / zero external search calls.
   */
  search(rawQuery, { scope = null, limit = 20, dedupe = true } = {}) {
    if (this.graphDirty) this.recomputeLinkAuthority();
    const parsed = parseSearchQuery(rawQuery);
    const effectiveScope = scope && scope !== "all" ? scope : parsed.scopeFilter;
    const N = this.docs.size;
    if (N === 0) {
      return {
        query: parsed,
        totalMatches: 0,
        dedupedCount: 0,
        blindedQueryTokens: parsed.terms.map((t) => blindKeywordToken(t, this.indexSaltHex)),
        results: [],
      };
    }

    // Gather candidate URLs from inverted index (or all docs if query has only filters)
    const candidates = new Set();
    if (parsed.terms.length > 0) {
      for (const term of parsed.terms) {
        const postings = this.inverted.get(term);
        if (postings) {
          for (const url of postings.keys()) candidates.add(url);
        }
      }
    } else {
      for (const url of this.docs.keys()) candidates.add(url);
    }

    const avgLen = this._averageFieldLengths();
    const k1 = 1.5;

    // Build IDF map for BM25F + query semantic vector
    const idfMap = new Map();
    for (const term of parsed.terms) {
      const df = this.inverted.get(term)?.size || 0;
      const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
      idfMap.set(term, idf);
    }
    const queryVec = computeSemanticVector(parsed.raw, idfMap);

    const scored = [];
    for (const url of candidates) {
      const doc = this.docs.get(url);
      if (!doc) continue;

      // Apply scope & filter operators
      if (effectiveScope === "dins" && doc.network !== "dins") continue;
      if (effectiveScope === "clearnet" && doc.network !== "clearnet") continue;
      if (effectiveScope === "gopher" && doc.docType !== "gopher") continue;
      if (parsed.siteFilter && !doc.host.endsWith(parsed.siteFilter) && !doc.url.toLowerCase().includes(parsed.siteFilter)) {
        continue;
      }
      if (parsed.pqOnly && !(doc.network === "dins" && doc.cryptoProof?.pqCertified)) continue;
      if (parsed.tlsPqOnly && !doc.tls?.pqHybridNegotiated) continue;

      // Exclusions (`-word`)
      let excludedHit = false;
      for (const ex of parsed.excluded) {
        if (this.inverted.get(ex)?.has(url)) {
          excludedHit = true;
          break;
        }
      }
      if (excludedHit) continue;

      // 1. BM25F multi-field lexical score
      let bm25f = 0;
      let matchedTerms = 0;
      for (const term of parsed.terms) {
        const counts = this.inverted.get(term)?.get(url);
        if (!counts) continue;
        matchedTerms += 1;
        let pseudoTf = 0;
        for (const [fname, w] of Object.entries(FIELD_WEIGHTS)) {
          const c = counts[fname] || 0;
          if (c === 0) continue;
          const b = FIELD_B[fname];
          const norm = 1 - b + b * ((doc.fieldLengths[fname] || 1) / avgLen[fname]);
          pseudoTf += (w * c) / norm;
        }
        const idf = idfMap.get(term) || 0.5;
        bm25f += idf * ((pseudoTf * (k1 + 1)) / (pseudoTf + k1));
      }

      // 2. Exact phrase & multi-term proximity boost
      let phraseBoost = 0;
      for (const ph of parsed.phrases) {
        if (doc.bodyLower.includes(ph)) phraseBoost += 1.0;
      }
      if (parsed.terms.length > 1) {
        const coverage = matchedTerms / parsed.terms.length;
        phraseBoost += coverage * 0.45;
      }

      // 3. Local 128-dim semantic cosine similarity
      const semanticCosine = parsed.terms.length > 0 ? cosineSimilarity(queryVec, doc.semanticVector) : 0;

      // 4. Link graph authority (PageRank + HITS) + Cryptographic Trust Prior
      const prScore = this.pageRank.get(url) || 0;
      const authScore = this.hitsAuth.get(url) || 0;
      const cryptoTrust = doc.cryptoTrustPrior || 0.35;

      // 5. Freshness decay (half-life ~180 days)
      const ageDays = Math.max(0, (Date.now() - doc.crawledAt) / (24 * 60 * 60 * 1000));
      const freshness = 1 / (1 + ageDays / 180);

      // Composite Google-class multi-signal ranking score
      const lexicalNorm = bm25f / (bm25f + 3.0);
      const finalScore =
        lexicalNorm * 0.42 +
        semanticCosine * 0.16 +
        prScore * 0.16 +
        authScore * 0.08 +
        cryptoTrust * 0.12 +
        Math.min(1, phraseBoost) * 0.04 +
        freshness * 0.02;

      const badges = [];
      if (doc.network === "dins") badges.push("DINS .tomato");
      if (doc.cryptoProof?.pqCertified) badges.push("FIPS 205 SLH-DSA");
      if (doc.cryptoProof?.merkleLeaf0Anchored) badges.push("Merkle Leaf-0");
      if (doc.docType === "gopher") badges.push("ZK-Gopher");
      if (doc.tls?.pqHybridNegotiated) badges.push("TLS 1.3 X25519MLKEM768");
      else if (doc.tls?.authorized) badges.push(`TLS ${doc.tls.protocol}`);

      scored.push({
        url: doc.url,
        host: doc.host,
        network: doc.network,
        docType: doc.docType,
        title: doc.title,
        snippet: buildKwicSnippet(doc.description || doc.body, parsed.terms, parsed.phrases),
        badges,
        simHash: doc.simHash,
        scores: {
          final: Number(finalScore.toFixed(4)),
          bm25f: Number(bm25f.toFixed(3)),
          semanticCosine: Number(semanticCosine.toFixed(3)),
          pageRank: Number(prScore.toFixed(3)),
          hitsAuth: Number(authScore.toFixed(3)),
          cryptoTrust: Number(cryptoTrust.toFixed(3)),
        },
        crawledAt: doc.crawledAt,
      });
    }

    scored.sort((a, b) => b.scores.final - a.scores.final);

    // 64-bit SimHash near-duplicate spam collapsing (Hamming distance <= 3)
    let dedupedCount = 0;
    const finalResults = [];
    for (const item of scored) {
      if (dedupe) {
        const dup = finalResults.some((kept) => hammingDistance64(kept.simHash, item.simHash) <= 3);
        if (dup) {
          dedupedCount += 1;
          continue;
        }
      }
      finalResults.push(item);
      if (finalResults.length >= limit) break;
    }

    return {
      query: parsed,
      totalMatches: scored.length,
      dedupedCount,
      blindedQueryTokens: parsed.terms.map((t) => blindKeywordToken(t, this.indexSaltHex)),
      results: finalResults,
    };
  }

  /**
   * Exports a zero-knowledge blinded inverted-index shard sealed under AES-256-GCM and striped into
   * 512-byte Reed-Solomon RS(4,2) Data Swarm cells — zero plaintext keywords ever touch relays!
   */
  exportSwarmIndexShard(shardKeyBytes) {
    if (!(shardKeyBytes instanceof Uint8Array) || shardKeyBytes.length !== 32) {
      throw new Error("exportSwarmIndexShard requires a 32-byte AES-256-GCM key.");
    }
    const entries = [];
    for (const [blindToken, docSet] of this.blindedInverted.entries()) {
      entries.push([blindToken, [...docSet]]);
    }
    const manifest = {
      proto: ZK_GOPHER_PROTO,
      merkleGenesisRoot: MERKLE_GENESIS_ROOT,
      exportedAt: Date.now(),
      docCount: this.docs.size,
      blindedTermCount: entries.length,
      entries,
    };
    const nonce = new Uint8Array(crypto.randomBytes(12));
    const aad = utf8ToBytes(`${ZK_GOPHER_PROTO}|${MERKLE_GENESIS_ROOT}`);
    const pt = utf8ToBytes(JSON.stringify(manifest));
    const ct = gcm(shardKeyBytes, nonce, aad).encrypt(pt);
    const wirePayload = utf8ToBytes(
      JSON.stringify({
        proto: ZK_GOPHER_PROTO,
        nonce: bytesToHex(nonce),
        ct: bytesToHex(ct),
      }),
    );
    const cells = stripeSwarm(wirePayload);
    return {
      proto: ZK_GOPHER_PROTO,
      docCount: this.docs.size,
      blindedTermCount: entries.length,
      cellCount: cells.length,
      cellBytes: cells[0]?.length || 512,
      cells,
    };
  }

  /** Recovers & decrypts a zero-knowledge blinded index shard from >= 4 of 6 RS(4,2) 512-byte cells. */
  static openSwarmIndexShard(cells, shardKeyBytes) {
    const recovered = recoverSwarm(cells);
    const env = JSON.parse(Buffer.from(recovered).toString("utf8"));
    if (env.proto !== ZK_GOPHER_PROTO) throw new Error("Invalid ZK-Gopher swarm shard protocol.");
    const aad = utf8ToBytes(`${ZK_GOPHER_PROTO}|${MERKLE_GENESIS_ROOT}`);
    const pt = gcm(shardKeyBytes, hexToBytes(env.nonce), aad).decrypt(hexToBytes(env.ct));
    return JSON.parse(Buffer.from(pt).toString("utf8"));
  }

  /** Saves encrypted index state to disk (Persistent Mode only; zero plaintext on disk). */
  saveEncryptedIndex(vaultKeyBytes) {
    if (!this.persistent || !this.dataDir || !vaultKeyBytes) return false;
    const p = path.join(this.dataDir, "zk-gopher-index.ftb");
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    const docsArr = [...this.docs.values()].map((d) => ({
      url: d.url,
      host: d.host,
      network: d.network,
      docType: d.docType,
      title: d.title,
      description: d.description,
      headings: d.headings,
      selector: d.selector,
      body: d.body,
      links: d.links,
      cryptoProof: d.cryptoProof,
      tls: d.tls,
      crawledAt: d.crawledAt,
    }));
    const nonce = new Uint8Array(crypto.randomBytes(12));
    const aad = utf8ToBytes(`${ZK_GOPHER_PROTO}-disk|${MERKLE_GENESIS_ROOT}`);
    const ct = gcm(vaultKeyBytes, nonce, aad).encrypt(utf8ToBytes(JSON.stringify({ docs: docsArr })));
    fs.writeFileSync(p, JSON.stringify({ proto: ZK_GOPHER_PROTO, nonce: bytesToHex(nonce), ct: bytesToHex(ct) }), {
      mode: 0o600,
    });
    return true;
  }

  /** Loads encrypted index state from disk (Persistent Mode only). */
  loadEncryptedIndex(vaultKeyBytes) {
    if (!this.dataDir || !vaultKeyBytes) return 0;
    const p = path.join(this.dataDir, "zk-gopher-index.ftb");
    if (!fs.existsSync(p)) return 0;
    const env = JSON.parse(fs.readFileSync(p, "utf8"));
    const aad = utf8ToBytes(`${ZK_GOPHER_PROTO}-disk|${MERKLE_GENESIS_ROOT}`);
    const pt = gcm(vaultKeyBytes, hexToBytes(env.nonce), aad).decrypt(hexToBytes(env.ct));
    const parsed = JSON.parse(Buffer.from(pt).toString("utf8"));
    let loaded = 0;
    for (const d of parsed.docs || []) {
      this.indexDocument(d);
      loaded += 1;
    }
    return loaded;
  }

  /** Wipes all RAM index structures cleanly (used on Destructive Mode Burn / Shred). */
  clearAll({ wipeDisk = false } = {}) {
    this.docs.clear();
    this.inverted.clear();
    this.blindedInverted.clear();
    this.inboundAnchors.clear();
    this.pageRank.clear();
    this.hitsAuth.clear();
    this.crawlLog = [];
    this.graphDirty = false;
    if (wipeDisk && this.dataDir) {
      const p = path.join(this.dataDir, "zk-gopher-index.ftb");
      if (fs.existsSync(p)) {
        try {
          fs.unlinkSync(p);
        } catch {
          // Ignore
        }
      }
    }
  }

  stats() {
    let dinsDocs = 0;
    let clearnetDocs = 0;
    let gopherDocs = 0;
    let pqCertifiedDocs = 0;
    for (const d of this.docs.values()) {
      if (d.network === "dins") dinsDocs += 1;
      else clearnetDocs += 1;
      if (d.docType === "gopher") gopherDocs += 1;
      if (d.cryptoProof?.pqCertified) pqCertifiedDocs += 1;
    }
    return {
      proto: ZK_GOPHER_PROTO,
      totalDocs: this.docs.size,
      dinsDocs,
      clearnetDocs,
      gopherDocs,
      pqCertifiedDocs,
      uniqueTerms: this.inverted.size,
      blindedTokens: this.blindedInverted.size,
      recentCrawls: this.crawlLog.slice(-15),
    };
  }
}
