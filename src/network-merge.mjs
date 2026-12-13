/**
 * Flying Tomato Windows Browser (v0.01) — Full-Node-Identical Network Merge Engine.
 *
 * Uses the 100% byte-identical `core/fednet.mjs` federation engine shared with
 * `flying-tomato-full-node` (Linux, macOS, Windows) so this browser joins, verifies,
 * observes, and merges with the Flying Tomato network using PRECISELY the same method
 * as a full node:
 *
 *   1. Signed Node Genesis + 7-Day Rotating Epoch Chain (`nodeid.mjs`)
 *   2. Mutual `POST /v1/discover { mode: "join", chain, dest, hello }` with bound PCH bulb
 *      verification (`verifyChain` + `openBoundBulb`) and peer-observation stamping
 *      (`flying-tomato-node-observed-v1`)
 *   3. Topological `seq`-ordered DAG delta sync (`mode: "have"` -> `mode: "get"` ->
 *      `mode: "chain"` -> `admitEntry`) with parent-before-child waiting queue drain
 *   4. Immutable Leaf-0 `MERKLE_GENESIS_ROOT` (`05/Dec/2026`) SHA-256 binary Merkle tree
 *      inclusion proofs and peer-floored First-Known-Action (FCFS) conflict resolution
 *   5. Swarm cell seeding verification (`POST /v1/seed/list { mode: "claims" }` ->
 *      `{ mode: "challenge", nonce, cells }` with `checkSeedAnswers`)
 *   6. I2P SAM 3.1 Stream dialer (`127.0.0.1:7656`) — zero clearnet, zero IPFS
 *
 * Session-Mode Discipline:
 *   - Destructive Mode: runs `fednet` in an owner-locked ephemeral `%TEMP%` directory that is
 *     wiped & unlinked on `burnSession()` or browser shutdown.
 *   - Persistent Mode: persists the Merkle-DAG, epoch chain, and joined peers under
 *     `<dataDir>/federation` (`0700`), rooted in the owner's Android-compatible 24-word Ed25519 key.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { bytesToHex } from "@noble/hashes/utils.js";

import {
  GENESIS_ANCHOR,
  MERKLE_GENESIS_ROOT,
  dinsDagKeys,
  normalizeTomatoHost,
  verifyDagMerkleProof,
  verifyPublicDinsListing,
} from "../core/dins-cert.mjs";
import { createFederation, destOk } from "../core/fednet.mjs";
import { parseCellName, seedAnswer } from "../core/nodeid.mjs";
import { createWindowsEphemeralDir, restrictWindowsDirAcl } from "../win/windows-browser.mjs";

const SAM_HOST = process.env.TOMATO_SAM_HOST || "127.0.0.1";
const SAM_PORT = Number(process.env.TOMATO_SAM_PORT || 7656);

/** Generates a syntactically valid synthetic I2P destination string for standalone/test operation when SAM is offline. */
function makeSyntheticI2pDest(seedHex) {
  const raw = crypto.createHash("sha512").update(`ft-browser-i2p-dest-v1|${seedHex}`).digest();
  // Repeat & base64-I2P encode (~516 chars, matching DEST_RE /^[A-Za-z0-9~-]{100,2048}={0,3}$/)
  const buf = Buffer.concat([raw, raw, raw, raw, raw, raw]).subarray(0, 387);
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "~");
}

/**
 * Minimal I2P SAM 3.1 Stream HTTP dialer speaking the exact `dialer.http(dest, method, path, body)`
 * interface expected by `core/fednet.mjs` (zero clearnet sockets — loopback SAM only).
 */
export function createSam31Dialer({ samHost = SAM_HOST, samPort = SAM_PORT, timeoutMs = 15_000 } = {}) {
  let sessionId = null;
  let localDest = null;

  function samRoundTrip(sock, cmdLine) {
    return new Promise((resolve, reject) => {
      let buf = "";
      const onData = (chunk) => {
        buf += chunk.toString("utf8");
        const nl = buf.indexOf("\n");
        if (nl >= 0) {
          sock.off("data", onData);
          resolve(buf.slice(0, nl).trim());
        }
      };
      sock.on("data", onData);
      sock.write(`${cmdLine}\n`);
    });
  }

  async function ensureSession() {
    if (sessionId && localDest) return { sessionId, localDest };
    const id = `ft-browser-${crypto.randomBytes(6).toString("hex")}`;
    const ctrl = net.createConnection({ host: samHost, port: samPort });
    ctrl.setTimeout(timeoutMs);
    await new Promise((res, rej) => {
      ctrl.once("connect", res);
      ctrl.once("error", rej);
    });
    const hello = await samRoundTrip(ctrl, "HELLO VERSION MIN=3.1 MAX=3.1");
    if (!hello.includes("RESULT=OK")) {
      ctrl.destroy();
      throw new Error(`I2P SAM 3.1 HELLO failed: ${hello}`);
    }
    const created = await samRoundTrip(ctrl, `SESSION CREATE STYLE=STREAM ID=${id} DESTINATION=TRANSIENT`);
    const m = /DESTINATION=([^\s]+)/.exec(created);
    if (!created.includes("RESULT=OK") || !m) {
      ctrl.destroy();
      throw new Error(`I2P SAM 3.1 SESSION CREATE failed: ${created}`);
    }
    sessionId = id;
    localDest = m[1];
    ctrl.unref();
    return { sessionId, localDest };
  }

  async function httpOverSam(dest, method, reqPath, body = null) {
    const { sessionId: sid } = await ensureSession();
    const sock = net.createConnection({ host: samHost, port: samPort });
    sock.setTimeout(timeoutMs);
    await new Promise((res, rej) => {
      sock.once("connect", res);
      sock.once("error", rej);
    });
    try {
      const h = await samRoundTrip(sock, "HELLO VERSION MIN=3.1 MAX=3.1");
      if (!h.includes("RESULT=OK")) throw new Error(`SAM stream HELLO failed: ${h}`);
      const c = await samRoundTrip(sock, `STREAM CONNECT ID=${sid} DESTINATION=${dest} SILENT=false`);
      if (!c.includes("RESULT=OK")) throw new Error(`SAM STREAM CONNECT failed: ${c}`);

      const jsonBody = body !== null && method !== "GET" ? JSON.stringify(body) : "";
      const reqText = [
        `${method} ${reqPath} HTTP/1.1`,
        "Host: dins.i2p",
        "Content-Type: application/json",
        `Content-Length: ${Buffer.byteLength(jsonBody)}`,
        "Connection: close",
        "",
        jsonBody,
      ].join("\r\n");
      sock.write(reqText);

      const raw = await new Promise((resolve, reject) => {
        const chunks = [];
        let total = 0;
        sock.on("data", (ch) => {
          total += ch.length;
          if (total > 12 * 1024 * 1024) {
            sock.destroy(new Error("SAM reply exceeded 12 MiB cap."));
            return;
          }
          chunks.push(ch);
        });
        sock.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
        sock.on("error", reject);
        sock.on("timeout", () => sock.destroy(new Error("SAM stream timed out.")));
      });

      const sep = raw.indexOf("\r\n\r\n");
      const bodyStr = sep >= 0 ? raw.slice(sep + 4) : raw;
      return JSON.parse(bodyStr || "{}");
    } finally {
      sock.destroy();
    }
  }

  return {
    http: httpOverSam,
    destination: () => localDest,
    ensureSession,
  };
}

/**
 * Full-Node-Identical Network Merge Controller for `flying-tomato-windows-browser`.
 * Wraps byte-identical `core/fednet.mjs` and aligns its storage lifecycle with
 * Destructive (volatile RAM/tmp) vs. Persistent (`dataDir/federation`) mode.
 */
export class BrowserNetworkMerge {
  constructor({ identityManager, dataDir = null, dialer = null, onDinsAdmitted = null, onDinsPublicListing = null } = {}) {
    this.identityManager = identityManager;
    this.baseDataDir = dataDir;
    this.customDialer = dialer;
    this.samDialer = createSam31Dialer();
    this.onDinsAdmitted = onDinsAdmitted;
    this.onDinsPublicListing = onDinsPublicListing;
    this.ephemeralDir = null;
    this.fed = null;
    this.cellStore = new Map(); // cellName -> Uint8Array(512)
    this.cellIndex = new Map(); // pieceId -> Set<cellName>
    this.localDestination = "";
    this.rebindIdentity();
  }

  _pickStorageDir() {
    if (this.identityManager.mode === "persistent" && this.baseDataDir) {
      const p = path.join(this.baseDataDir, "federation");
      fs.mkdirSync(p, { recursive: true, mode: 0o700 });
      restrictWindowsDirAcl(p);
      return p;
    }
    // Destructive mode: owner-locked ephemeral directory under Windows %TEMP% (zero Linux /dev/shm dependency)
    this.ephemeralDir = createWindowsEphemeralDir("ft-win-browser-fed-");
    return this.ephemeralDir;
  }

  _emitPublicVisibilityChange(tk, pubEntry) {
    if (!pubEntry?.body || typeof this.onDinsPublicListing !== "function") return;
    if (pubEntry.body.visibility === "private") {
      try {
        this.onDinsPublicListing({ action: "remove", tk, entry: pubEntry });
      } catch {
        // Never disrupt DAG admission
      }
      return;
    }
    if (pubEntry.body.visibility !== "public") return;
    const certEntry = this.fed.live("dins-cert", tk);
    if (!certEntry?.body) return;
    const ownerMatches =
      certEntry.body.format === "ftpk-pgp-v1"
        ? certEntry.body.pub === pubEntry.body.tkPub
        : certEntry.body.parental?.edPub === pubEntry.body.edPub;
    if (!ownerMatches) return;
    try {
      this.onDinsPublicListing({
        action: "index",
        tk,
        entry: pubEntry,
        listing: pubEntry.body,
        certEntry,
      });
    } catch {
      // Never disrupt DAG admission
    }
  }

  /** Re-initializes `core/fednet.mjs` against the browser's active Ed25519 identity and session mode. */
  rebindIdentity({ wipePreviousEphemeral = true } = {}) {
    if (wipePreviousEphemeral && this.ephemeralDir && fs.existsSync(this.ephemeralDir)) {
      fs.rmSync(this.ephemeralDir, { recursive: true, force: true });
      this.ephemeralDir = null;
    }

    const id = this.identityManager.identity;
    const keys = {
      edSecret: bytesToHex(id.edSecret),
      edPub: id.edPubHex,
    };
    this.localDestination = this.samDialer.destination() || makeSyntheticI2pDest(id.edPubHex);
    const dataPath = this._pickStorageDir();

    this.fed = createFederation({
      DATA: dataPath,
      keys,
      destination: () => this.localDestination,
      dialer: () => this.customDialer || this.samDialer,
      cells: {
        index: () => this.cellIndex,
        read: (name) => this.cellStore.get(name) || null,
      },
      onChange: (kind, added) => {
        if (!added?.body) return;
        if (kind === "dins-public") {
          this._emitPublicVisibilityChange(added.body.tk, added);
          return;
        }
        if (kind === "dins-cert") {
          if (typeof this.onDinsAdmitted === "function") {
            try {
              this.onDinsAdmitted(added);
            } catch {
              // Never disrupt DAG admission
            }
          }
          // If a matching opt-in `dins-public` record arrived earlier in the same sync wave, index it now.
          const tk =
            added.body.format === "ftpk-pgp-v1"
              ? added.body.tk
              : added.body.item?.address
                ? dinsDagKeys(added.body.item.address).tk
                : "";
          if (tk) {
            const pub = this.fed.live("dins-public", tk);
            if (pub) this._emitPublicVisibilityChange(tk, pub);
          }
        }
      },
    });
    return this.status();
  }

  /** Stores a 512-byte RS(4,2) swarm cell locally so peers can challenge & verify our swarm seeding. */
  putSwarmCell(name, bytes) {
    const parsed = parseCellName(name);
    if (!parsed || !(bytes instanceof Uint8Array) || bytes.length !== 512) {
      throw new Error("Invalid 512-byte swarm cell or cell name.");
    }
    this.cellStore.set(name, new Uint8Array(bytes));
    if (!this.cellIndex.has(parsed.id)) this.cellIndex.set(parsed.id, new Set());
    this.cellIndex.get(parsed.id).add(name);
  }

  /** Adds full-node peer destination(s) using `fednet.setPeers` and executes full-node `fed.sync()`. */
  async joinAndSync(peerDests = [], now = Date.now()) {
    const clean = (Array.isArray(peerDests) ? peerDests : [peerDests])
      .map((d) => String(d || "").trim())
      .filter((d) => destOk(d));
    if (clean.length === 0) {
      throw new Error("Provide at least one valid I2P destination (100..2048 base64-I2P chars) to join.");
    }
    this.fed.setPeers({ add: clean, standalone: false });
    const status = await this.fed.sync(now);
    return {
      ok: true,
      joinedPeers: clean,
      status,
    };
  }

  /** Runs a full-node federation sync pass across all currently joined peers. */
  async syncAll(now = Date.now()) {
    return await this.fed.sync(now);
  }

  /** Returns ONLY opt-in Public Searchable `.tomato` DINS listings from the merged Merkle-DAG. */
  publicDinsDirectory({ query = "", limit = 100 } = {}) {
    return this.fed.publicDinsDirectory({ query, limit });
  }

  /**
   * Resolves a `.tomato` DINS domain directly from our merged local Merkle-DAG (`fednet.mjs`),
   * returning the record along with a verified SHA-256 Leaf-0 (`MERKLE_GENESIS_ROOT`) Merkle
   * inclusion proof, DAG causal path, visibility (`"private"` by default vs. opt-in `"public"`),
   * and peer-floored First-Known-Action timestamp.
   */
  resolveDinsFromDag(hostOrLocator) {
    const raw = String(hostOrLocator || "").trim();
    if (!raw) return null;
    let key = raw.toLowerCase();
    let host = "";
    let blindedToken = "";

    if (key.endsWith(".tomato") || key.startsWith("dins://")) {
      host = normalizeTomatoHost(key.replace(/^dins:\/\//, ""));
      const keys = dinsDagKeys(host);
      blindedToken = keys.tk;
      keys.key.fill(0);
      // Check blinded token first (`ftpk-pgp-v1`), then plaintext host (`cert-v1`)
      const entry = this.fed.live("dins-cert", blindedToken) || this.fed.live("dins-cert", host);
      if (!entry) return null;
      return this._formatDagResolution(entry, { host, blindedToken });
    }

    const entry = this.fed.live("dins-cert", key);
    if (!entry) return null;
    const tkFallback =
      entry.body?.format === "ftpk-pgp-v1"
        ? entry.body.tk
        : entry.body?.item?.address
          ? dinsDagKeys(entry.body.item.address).tk
          : key;
    return this._formatDagResolution(entry, { host: entry.body?.item?.address || key, blindedToken: tkFallback });
  }

  _formatDagResolution(entry, { host, blindedToken }) {
    const merkle = this.fed.merkle(entry.id);
    const merkleCheck = merkle?.proof
      ? verifyDagMerkleProof(merkle.proof, { expectedAnchor: MERKLE_GENESIS_ROOT, expectedRoot: merkle.root })
      : { ok: false, reason: "missing-proof" };
    const dagPath = this.fed.pathOf(entry.id);
    const firstSeen = dagPath?.firstSeen || this.fed.entryFirstSeen(entry.id);
    const isBlinded = entry.body?.format === "ftpk-pgp-v1";
    const tkKey = isBlinded ? entry.body.tk : blindedToken;
    const pubRec = tkKey ? this.fed.live("dins-public", tkKey) : null;
    const pubOwnerMatches = Boolean(
      pubRec?.body?.visibility === "public" &&
        (isBlinded ? entry.body.pub === pubRec.body.tkPub : entry.body.parental?.edPub === pubRec.body.edPub),
    );
    const visibility = pubOwnerMatches ? "public" : "private";
    return {
      id: entry.id,
      host,
      blindedToken: tkKey,
      format: isBlinded ? "ftpk-pgp-v1" : "cert-v1",
      visibility,
      publicListing: visibility === "public" ? pubRec.body : null,
      record: isBlinded ? entry.body : null,
      cert: isBlinded ? null : entry.body,
      seen: entry.seen,
      firstSeen,
      merkle,
      merkleProofValid: merkleCheck.ok,
      merkleGenesisRoot: MERKLE_GENESIS_ROOT,
      path: dagPath,
    };
  }

  /**
   * Handles inbound full-node wire protocol messages (`POST /v1/discover`, `GET /v1/card`,
   * `GET /v1/health`, `POST /v1/seed/list`) identically to `flying-tomato-full-node/server.mjs`
   * so full nodes can mutually join, pull DAG deltas, and challenge this browser over I2P.
   */
  handleFullNodeDiscover(body, now = Date.now()) {
    const mode = String(body?.mode || "");
    if (mode === "join") return this.fed.onJoin(body, now);
    if (mode === "have") return this.fed.have(Math.max(0, Math.floor(Number(body.since)) || 0));
    if (mode === "get") return this.fed.get(body.ids);
    if (mode === "chain") {
      const chain = this.fed.nodeChain(String(body.nodePub || ""));
      if (!chain) throw Object.assign(new Error("No chain held for that node."), { status: 404 });
      return { chain };
    }
    if (mode === "path") {
      const p = this.fed.pathOf(String(body.id || ""));
      if (!p) throw Object.assign(new Error("Entry not found in DAG."), { status: 404 });
      return p;
    }
    if (mode === "dins-directory") {
      return this.fed.publicDinsDirectory({
        query: typeof body.q === "string" ? body.q : typeof body.query === "string" ? body.query : "",
        limit: Math.min(200, Math.max(1, Math.floor(Number(body.limit) || 50))),
      });
    }
    if (mode === "dins-visibility") {
      const pv = verifyPublicDinsListing(body.listing, { now });
      if (!pv.ok) throw Object.assign(new Error(`Invalid DINS visibility listing: ${pv.reason}`), { status: 403 });
      const bound = this.fed.live("dins-cert", pv.tk);
      if (!bound) throw Object.assign(new Error("Bind a certified .tomato DINS record before setting visibility."), { status: 404 });
      const ownerMatches =
        bound.body?.format === "ftpk-pgp-v1"
          ? bound.body.pub === pv.tkPub
          : bound.body?.parental?.edPub === pv.owner;
      if (!ownerMatches) {
        throw Object.assign(new Error("Only the certified .tomato owner may change visibility."), { status: 403 });
      }
      const out = this.fed.publish("dins-public", body.listing, now);
      if (!out.ok) throw Object.assign(new Error(out.why || "Visibility update refused."), { status: 409 });
      return { ok: true, id: out.id, tk: pv.tk, visibility: pv.visibility, address: pv.address, merkle: this.fed.merkle(out.id) };
    }
    if (mode === "dins-resolve") {
      const locator = body.tk || body.zkLocator || body.dins || body.address || "";
      const got = this.resolveDinsFromDag(locator);
      if (!got) throw Object.assign(new Error("No certified .tomato DINS record found in merged DAG."), { status: 404 });
      return got;
    }
    throw Object.assign(new Error(`Unsupported discover mode on browser mesh endpoint: ${mode}`), { status: 400 });
  }

  handleSeedList(body, now = Date.now()) {
    const mode = String(body?.mode || "");
    if (mode === "claims") {
      return this.fed.claims();
    }
    if (mode === "challenge") {
      return this.fed.answer(body, now);
    }
    throw Object.assign(new Error(`Unsupported seed/list mode: ${mode}`), { status: 400 });
  }

  handleCard(includeChain = false, now = Date.now()) {
    const chain = this.fed.chain();
    const current = chain.epochs[chain.epochs.length - 1];
    const st = this.fed.status(now);
    const body = {
      v: 1,
      role: "flying-tomato-windows-browser",
      nodePub: chain.genesis.nodePub,
      genesis: chain.genesis,
      epoch: current,
      dest: this.localDestination,
      merkleRoot: st.merkleRoot || MERKLE_GENESIS_ROOT,
      anchor: GENESIS_ANCHOR,
      ...(includeChain ? { chain } : {}),
    };
    return { ...body, hello: this.fed.hello(body, now) };
  }

  /** Destroys ephemeral federation storage (Destructive Mode Burn) and rebinds cleanly. */
  destroyAndRebind({ wipeDisk = false } = {}) {
    if (this.ephemeralDir && fs.existsSync(this.ephemeralDir)) {
      fs.rmSync(this.ephemeralDir, { recursive: true, force: true });
      this.ephemeralDir = null;
    }
    if (wipeDisk && this.baseDataDir) {
      const persDir = path.join(this.baseDataDir, "federation");
      if (fs.existsSync(persDir)) fs.rmSync(persDir, { recursive: true, force: true });
    }
    this.cellStore.clear();
    this.cellIndex.clear();
    return this.rebindIdentity({ wipePreviousEphemeral: false });
  }

  status(now = Date.now()) {
    const st = this.fed.status(now);
    return {
      ...st,
      mode: this.identityManager.mode,
      destination: this.localDestination,
      merkleRoot: st.merkleRoot || MERKLE_GENESIS_ROOT,
      merkleGenesisRoot: MERKLE_GENESIS_ROOT,
      swarmCellCount: this.cellStore.size,
      usesExactFednet: true,
    };
  }
}
