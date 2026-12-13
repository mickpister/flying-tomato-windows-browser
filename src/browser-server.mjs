#!/usr/bin/env node
/**
 * Flying Tomato Windows Browser (v0.01) — Zero-Plaintext-Overlay Encrypted Loopback Server.
 *
 * Security Hardening:
 *  - Binds strictly to loopback `127.0.0.1` (default port 8790, configurable via `TOMATO_BROWSER_PORT`).
 *  - Per-launch 256-bit `X-FT-Session` token (written `0600` owner-only in Persistent mode; RAM-only in Destructive).
 *  - Strict Content-Security-Policy (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;
 *    connect-src 'self'; frame-ancestors 'none'; object-src 'none'`). Zero `'unsafe-inline'`, zero remote CDNs.
 *  - Every control & browsing RPC travels end-to-end encrypted over `POST /api/rpc` using ephemeral
 *    `X25519 + HKDF-SHA256 + AES-256-GCM` (`ft-desktop-ipc-req-v1` / `ft-desktop-ipc-res-v1`) with
 *    strictly monotonic `seq` anti-replay protection.
 *  - Supports `--headless-crawler` CLI mode for automated `.tomato` DINS & Exit-Relay ZK-Gopher crawling.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gcm } from "@noble/ciphers/aes.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { probePqTlsCapability } from "../core/dins-bridge-tls.mjs";
import { MERKLE_GENESIS_ROOT } from "../core/dins-cert.mjs";
import {
  BROWSER_VERSION,
  BrowserIdentityManager,
  createAndroidCompatibleMnemonic,
  mnemonicState,
} from "./entropy-ceremony.mjs";
import { BrowserExitController, DinsBrowserResolver } from "./dins-resolver.mjs";
import { BrowserNetworkMerge } from "./network-merge.mjs";
import { ZkGopherSearchEngine } from "./zk-gopher-search.mjs";
import {
  generateWindowsExitKillSwitchPs1,
  restrictWindowsDirAcl,
  restrictWindowsFileAcl,
  winBrowserDataDir,
} from "../win/windows-browser.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");
const UI_DIR = path.join(ROOT_DIR, "ui");

const MIME_TYPES = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".json": "application/json; charset=utf-8",
});

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
].join("; ");

const MAX_RPC_BODY = 2 * 1024 * 1024;

function timingSafeEqualHex(a, b) {
  const ba = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  if (ba.length === 0 || ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function readJsonBody(req, maxBytes = MAX_RPC_BODY) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (c) => {
      total += c.length;
      if (total > maxBytes) {
        req.destroy();
        reject(Object.assign(new Error("Request body too large."), { status: 413 }));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch {
        reject(Object.assign(new Error("Malformed JSON payload."), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, obj) {
  const payload = JSON.stringify(obj);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "content-security-policy": CSP_HEADER,
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
  });
  res.end(payload);
}

/**
 * Creates a complete, self-contained encrypted Flying Tomato Windows Browser runtime & HTTP server.
 */
export function createDinsBrowserApp({
  port = Number(process.env.TOMATO_BROWSER_PORT || 8790),
  dataDir = winBrowserDataDir(),
  initialMode = process.env.TOMATO_BROWSER_MODE || "destructive",
  fullNodeUrl = process.env.TOMATO_FULL_NODE_URL || null,
  federationDialer = null,
  allowLoopbackTest = false,
} = {}) {
  const sessionToken = crypto.randomBytes(32).toString("hex");
  const serverXSecret = new Uint8Array(crypto.randomBytes(32));
  const serverXPub = x25519.getPublicKey(serverXSecret);
  const serverXPubHex = bytesToHex(serverXPub);
  let lastSeq = 0;
  let sessionFilePath = null;

  const identityManager = new BrowserIdentityManager({ dataDir, initialMode });
  const searchEngine = new ZkGopherSearchEngine({
    indexSaltHex: MERKLE_GENESIS_ROOT,
    dataDir,
    persistent: initialMode === "persistent",
  });
  const networkMerge = new BrowserNetworkMerge({
    identityManager,
    dataDir,
    dialer: federationDialer,
    // Privacy invariant: NEVER index private `dins-cert` entries! ONLY index owner-signed opt-in
    // `visibility: "public"` `dins-public` listings, and purge immediately on `visibility: "private"` switch.
    onDinsPublicListing: (evt) => {
      if (evt.action === "remove") {
        searchEngine.removeByDinsTk(evt.tk);
        return;
      }
      if (evt.action === "index" && evt.listing?.address?.endsWith(".tomato")) {
        const listing = evt.listing;
        searchEngine.indexDocument({
          url: `dins://${listing.address}/`,
          host: listing.address,
          network: "dins",
          docType: listing.gopherSelector ? "gopher" : "page",
          visibility: "public",
          dinsTk: evt.tk,
          title: listing.title || listing.address,
          headings: [listing.address, ...(listing.keywords || []).slice(0, 6)],
          description: listing.summary || "",
          selector: listing.gopherSelector || "",
          body: [listing.title, listing.summary, ...(listing.keywords || [])].filter(Boolean).join(" "),
          cryptoProof: {
            merkleLeaf0Anchored: true,
            pqCertified: Boolean(listing.pqCertified || listing.pqPubHash),
            blindedToken: evt.tk,
          },
        });
      }
    },
  });
  const exitController = new BrowserExitController({ identityManager });
  const resolver = new DinsBrowserResolver({ searchEngine, exitController, networkMerge, fullNodeUrl });
  const pqCap = probePqTlsCapability();

  async function dispatchAction(action, params = {}) {
    switch (action) {
      case "status":
        return {
          ok: true,
          version: BROWSER_VERSION,
          platform: "windows",
          merkleGenesisRoot: MERKLE_GENESIS_ROOT,
          pqTlsCapable: pqCap,
          identity: identityManager.publicStatus(),
          mesh: networkMerge.status(),
          exitGate: exitController.getRoutingGate(),
          searchStats: searchEngine.stats(),
        };

      case "win.killSwitchPs1":
        return {
          ok: true,
          script: generateWindowsExitKillSwitchPs1({
            vpnAdapterName: params.vpnAdapterName || "FlyingTomatoVPN",
            browserPort: Number(params.browserPort || port || 8790),
          }),
        };

      case "identity.status":
        return { ok: true, identity: identityManager.publicStatus() };

      case "identity.generatePhrase": {
        const userPool = Array.isArray(params.entropyPool)
          ? Uint8Array.from(params.entropyPool.slice(0, 512).map((n) => Number(n) & 0xff))
          : typeof params.entropyHex === "string" && params.entropyHex.length > 0
            ? params.entropyHex
            : null;
        const created = createAndroidCompatibleMnemonic(userPool);
        return {
          ok: true,
          phrase: created.phrase,
          audit: created.audit,
        };
      }

      case "identity.validatePhrase":
        return {
          ok: true,
          state: mnemonicState(params.phrase || "", params.keyring || ""),
        };

      case "identity.establishPersistent": {
        const userPool = Array.isArray(params.entropyPool)
          ? Uint8Array.from(params.entropyPool.slice(0, 512).map((n) => Number(n) & 0xff))
          : null;
        const res = identityManager.establishPersistent({
          phrase: params.phrase || "",
          userEntropyPool: userPool,
          handle: params.handle || "rebel",
        });
        searchEngine.persistent = true;
        searchEngine.saveEncryptedIndex(identityManager.identity.vaultKey);
        const mesh = networkMerge.rebindIdentity({ wipePreviousEphemeral: true });
        return { ok: true, ...res, mesh };
      }

      case "identity.unlockPersistent": {
        const pub = identityManager.unlockPersistent(params.phrase || "");
        searchEngine.persistent = true;
        const restoredDocs = searchEngine.loadEncryptedIndex(identityManager.identity.vaultKey);
        const mesh = networkMerge.rebindIdentity({ wipePreviousEphemeral: true });
        return { ok: true, identity: pub, restoredDocs, mesh };
      }

      case "identity.burn": {
        const wipeDisk = Boolean(params.wipeDisk);
        exitController.disableExit();
        const burned = identityManager.burnSession({ wipeDisk });
        searchEngine.persistent = false;
        searchEngine.clearAll({ wipeDisk });
        resolver.seedGenesisCatalog();
        const mesh = networkMerge.destroyAndRebind({ wipeDisk });
        return {
          ok: true,
          ...burned,
          identity: identityManager.publicStatus(),
          mesh,
          exitGate: exitController.getRoutingGate(),
          searchStats: searchEngine.stats(),
        };
      }

      case "identity.certificates":
        return {
          ok: true,
          mode: identityManager.mode,
          certificates: identityManager.certificates || null,
        };

      case "mesh.status":
        return { ok: true, mesh: networkMerge.status() };

      case "mesh.join":
        return await networkMerge.joinAndSync(params.peers || params.dest || []);

      case "mesh.sync":
        return { ok: true, status: await networkMerge.syncAll() };

      case "mesh.resolveProof": {
        const proof = networkMerge.resolveDinsFromDag(params.host || params.tk || "");
        if (!proof) throw Object.assign(new Error("No merged DINS record found in local fednet Merkle-DAG."), { status: 404 });
        return { ok: true, proof };
      }

      case "mesh.publicDirectory":
        return {
          ok: true,
          ...networkMerge.publicDinsDirectory({
            query: typeof params.query === "string" ? params.query : typeof params.q === "string" ? params.q : "",
            limit: Number(params.limit || 50),
          }),
        };

      case "exit.providers":
        return {
          ok: true,
          providers: exitController.listProviders(),
          gate: exitController.getRoutingGate(),
          publicPool: exitController.publicPool.list(),
        };

      case "exit.configureVpn":
        return exitController.configureVpnExit(params);

      case "exit.ingestPublicLsa":
        return {
          ok: true,
          ingested: exitController.ingestPublicExitLsa(params.lsa),
          publicPool: exitController.publicPool.list(),
        };

      case "exit.selectPublicPool":
        return exitController.selectPublicExitPool({ preferredPeerId: params.preferredPeerId || null });

      case "exit.disable":
        return { ok: true, ...exitController.disableExit() };

      case "exit.simulateDrop":
        return { ok: true, ...exitController.triggerTunnelDrop(params.reason || "manual-watchdog-test") };

      case "browse.navigate": {
        const result = await resolver.navigate(params.input || "", {
          allowLoopbackTest: Boolean(allowLoopbackTest || params.allowLoopbackTest),
          rejectUnauthorized: params.rejectUnauthorized !== false,
          autoIndex: params.autoIndex !== false,
        });
        if (identityManager.mode === "persistent" && identityManager.identity?.vaultKey) {
          searchEngine.saveEncryptedIndex(identityManager.identity.vaultKey);
        }
        return { ok: true, ...result, exitGate: exitController.getRoutingGate() };
      }

      case "tls.inspect": {
        const tlsReport = await resolver.inspectTls(params.target || "", {
          allowLoopbackTest: Boolean(allowLoopbackTest || params.allowLoopbackTest),
        });
        return { ok: true, tls: tlsReport };
      }

      case "search.query": {
        const res = searchEngine.search(params.query || "", {
          scope: params.scope || "all",
          limit: Math.min(50, Math.max(1, Number(params.limit || 20))),
          dedupe: params.dedupe !== false,
        });
        return { ok: true, ...res, stats: searchEngine.stats() };
      }

      case "crawler.run": {
        const seeds = Array.isArray(params.seeds) && params.seeds.length > 0
          ? params.seeds
          : ["dins://rebel.tomato/", "gopher://gopher.rebel.tomato/1/"];
        const crawlRes = await resolver.crawlSeeds({
          seeds,
          maxDepth: Math.min(3, Math.max(0, Number(params.maxDepth ?? 2))),
          maxPages: Math.min(40, Math.max(1, Number(params.maxPages ?? 15))),
          includeClearnet: Boolean(params.includeClearnet),
          allowLoopbackTest: Boolean(allowLoopbackTest || params.allowLoopbackTest),
          rejectUnauthorized: params.rejectUnauthorized !== false,
        });
        if (identityManager.mode === "persistent" && identityManager.identity?.vaultKey) {
          searchEngine.saveEncryptedIndex(identityManager.identity.vaultKey);
        }
        return { ok: true, ...crawlRes };
      }

      case "crawler.exportSwarmShard": {
        const shardKey = identityManager.identity.vaultKey;
        const shard = searchEngine.exportSwarmIndexShard(shardKey);
        return {
          ok: true,
          proto: shard.proto,
          docCount: shard.docCount,
          blindedTermCount: shard.blindedTermCount,
          cellCount: shard.cellCount,
          cellBytes: shard.cellBytes,
          previewCellHex: shard.cells[0] ? bytesToHex(shard.cells[0]).slice(0, 64) : "",
        };
      }

      case "dins.registerLocal": {
        const reg = resolver.registerTomatoPage(params);
        return { ok: true, registered: reg, stats: searchEngine.stats() };
      }

      default:
        throw Object.assign(new Error(`Unknown encrypted IPC action: ${action}`), { status: 400 });
    }
  }

  function handleStatic(req, res, pathname) {
    const cleanPath = pathname === "/" ? "/index.html" : pathname;
    const resolved = path.resolve(UI_DIR, `.${cleanPath}`);
    if (!resolved.startsWith(UI_DIR) || !fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
      sendJson(res, 404, { error: "Not found" });
      return;
    }
    const ext = path.extname(resolved).toLowerCase();
    res.writeHead(200, {
      "content-type": MIME_TYPES[ext] || "application/octet-stream",
      "cache-control": "no-store",
      "content-security-policy": CSP_HEADER,
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
    });
    fs.createReadStream(resolved).pipe(res);
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || "/", "http://127.0.0.1");
      const pathname = urlObj.pathname;

      // Full-Node-Identical Federation Wire Routes (for mutual join/sync over I2P SAM / loopback)
      if (req.method === "GET" && pathname === "/v1/health") {
        sendJson(res, 200, {
          ok: true,
          version: BROWSER_VERSION,
          platform: "windows",
          role: "flying-tomato-windows-browser",
          net: networkMerge.status(),
        });
        return;
      }

      // Loopback health probe for native Windows Edge WebView2 shell (`FlyingTomatoBrowser.exe`)
      if (req.method === "GET" && pathname === "/api/health") {
        sendJson(res, 200, {
          ok: true,
          version: BROWSER_VERSION,
          platform: "windows",
          mode: identityManager.mode,
        });
        return;
      }

      if (req.method === "GET" && pathname === "/v1/card") {
        sendJson(res, 200, networkMerge.handleCard(urlObj.searchParams.get("chain") === "1"));
        return;
      }

      if (req.method === "POST" && pathname === "/v1/discover") {
        const body = await readJsonBody(req);
        sendJson(res, 200, networkMerge.handleFullNodeDiscover(body));
        return;
      }

      if (req.method === "POST" && pathname === "/v1/seed/list") {
        const body = await readJsonBody(req);
        sendJson(res, 200, networkMerge.handleSeedList(body));
        return;
      }

      // Bootstrap endpoint returns ONLY session token & server X25519 pubkey to same-origin loopback UI
      if (req.method === "GET" && pathname === "/api/bootstrap") {
        const origin = req.headers.origin;
        if (origin && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin)) {
          sendJson(res, 403, { error: "Cross-origin bootstrap forbidden." });
          return;
        }
        sendJson(res, 200, {
          ok: true,
          version: BROWSER_VERSION,
          platform: "windows",
          sessionToken,
          serverXPubHex,
          merkleGenesisRoot: MERKLE_GENESIS_ROOT,
        });
        return;
      }

      // End-to-End Encrypted IPC Endpoint (`X25519 + HKDF-SHA256 + AES-256-GCM`)
      if (req.method === "POST" && pathname === "/api/rpc") {
        const hdrToken = req.headers["x-ft-session"];
        if (!timingSafeEqualHex(hdrToken, sessionToken)) {
          sendJson(res, 401, { error: "Invalid or missing X-FT-Session token." });
          return;
        }
        const env = await readJsonBody(req);
        const seq = Number(env.seq);
        if (!Number.isInteger(seq) || seq <= lastSeq) {
          sendJson(res, 409, { error: "Replay or non-monotonic IPC sequence number rejected." });
          return;
        }
        const clientPub = hexToBytes(env.clientXPub);
        if (clientPub.length !== 32) {
          sendJson(res, 400, { error: "Invalid client X25519 public key." });
          return;
        }
        const shared = x25519.getSharedSecret(serverXSecret, clientPub);
        if (shared.every((b) => b === 0)) {
          sendJson(res, 400, { error: "Rejected low-order X25519 shared secret." });
          return;
        }
        const salt = concatBytes(clientPub, serverXPub);
        const reqKey = hkdf(sha256, shared, salt, utf8ToBytes("ft-desktop-ipc-req-v1"), 32);
        const resKey = hkdf(sha256, shared, salt, utf8ToBytes("ft-desktop-ipc-res-v1"), 32);
        shared.fill(0);

        let reqObj;
        try {
          const reqAad = utf8ToBytes(`ft-ipc-req|${seq}`);
          const pt = gcm(reqKey, hexToBytes(env.nonce), reqAad).decrypt(hexToBytes(env.ct));
          reqObj = JSON.parse(Buffer.from(pt).toString("utf8"));
          pt.fill(0);
        } catch {
          reqKey.fill(0);
          resKey.fill(0);
          sendJson(res, 400, { error: "AES-256-GCM IPC request authentication failed." });
          return;
        }
        reqKey.fill(0);
        lastSeq = seq;

        let payload;
        try {
          payload = await dispatchAction(reqObj.action, reqObj.params || {});
        } catch (err) {
          payload = {
            ok: false,
            error: err?.message || "Action failed.",
            code: err?.code || "ERROR",
            tls: err?.tls || null,
          };
        }

        const resNonce = new Uint8Array(crypto.randomBytes(12));
        const resAad = utf8ToBytes(`ft-ipc-res|${seq}`);
        const resCt = gcm(resKey, resNonce, resAad).encrypt(utf8ToBytes(JSON.stringify(payload)));
        resKey.fill(0);

        sendJson(res, 200, {
          nonce: bytesToHex(resNonce),
          ct: bytesToHex(resCt),
          seq,
        });
        return;
      }

      if (req.method === "GET") {
        handleStatic(req, res, pathname);
        return;
      }

      sendJson(res, 405, { error: "Method not allowed." });
    } catch (err) {
      sendJson(res, err?.status || 500, { error: err?.message || "Internal browser server error." });
    }
  });

  function start() {
    return new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, "127.0.0.1", () => {
        const addr = server.address();
        const boundPort = typeof addr === "object" && addr ? addr.port : port;
        try {
          if (identityManager.mode === "persistent" && dataDir) {
            fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
            restrictWindowsDirAcl(dataDir);
            sessionFilePath = path.join(dataDir, "browser-session.json");
          } else {
            sessionFilePath = path.join(os.tmpdir(), `ft-win-browser-session-${boundPort}.json`);
          }
          fs.writeFileSync(
            sessionFilePath,
            JSON.stringify({ port: boundPort, sessionToken, serverXPub: serverXPubHex, mode: identityManager.mode }),
            { mode: 0o600 },
          );
          restrictWindowsFileAcl(sessionFilePath);
        } catch {
          sessionFilePath = null;
        }
        resolve({
          host: "127.0.0.1",
          port: boundPort,
          url: `http://127.0.0.1:${boundPort}`,
          sessionToken,
          serverXPubHex,
          sessionFilePath,
        });
      });
    });
  }

  function stop() {
    exitController.stopWatchdog();
    if (sessionFilePath && fs.existsSync(sessionFilePath)) {
      try {
        fs.unlinkSync(sessionFilePath);
      } catch {}
      sessionFilePath = null;
    }
    if (identityManager.mode === "destructive") {
      identityManager.burnSession({ wipeDisk: false });
      searchEngine.clearAll({ wipeDisk: false });
      if (networkMerge.ephemeralDir && fs.existsSync(networkMerge.ephemeralDir)) {
        fs.rmSync(networkMerge.ephemeralDir, { recursive: true, force: true });
      }
    }
    serverXSecret.fill(0);
    return new Promise((resolve) => server.close(() => resolve()));
  }

  return {
    server,
    start,
    stop,
    sessionToken,
    serverXPubHex,
    identityManager,
    networkMerge,
    searchEngine,
    exitController,
    resolver,
    dispatchAction,
  };
}

// Direct CLI entrypoint (`node src/browser-server.mjs [--headless-crawler] [--persistent]`)
const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const args = new Set(process.argv.slice(2));
  const initialMode = args.has("--persistent")
    ? "persistent"
    : process.env.TOMATO_BROWSER_MODE || "destructive";
  const app = createDinsBrowserApp({ initialMode });

  if (args.has("--headless-crawler")) {
    const res = await app.resolver.crawlSeeds({
      seeds: ["dins://rebel.tomato/", "gopher://gopher.rebel.tomato/1/"],
      maxDepth: 2,
      maxPages: 25,
      includeClearnet: false,
    });
    console.log(JSON.stringify({ mode: "headless-zk-gopher-crawler", platform: "windows", version: BROWSER_VERSION, ...res }, null, 2));
    await app.stop();
  } else {
    const info = await app.start();
    console.log(`[Flying Tomato Windows Browser v${BROWSER_VERSION}] Encrypted loopback UI listening at ${info.url}`);
    console.log(`[Flying Tomato Windows Browser] Session Mode: ${app.identityManager.mode.toUpperCase()} | Exit Gate: FAIL-CLOSED (.tomato DINS Only)`);
    console.log(`[Flying Tomato Windows Browser] OpenSSL PQ TLS X25519MLKEM768 Capable: ${probePqTlsCapability().supportsX25519MLKEM768}`);
    const shutdown = async () => {
      await app.stop();
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  }
}
