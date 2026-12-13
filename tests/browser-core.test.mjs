import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  BROWSER_VERSION,
  BrowserIdentityManager,
  createAndroidCompatibleMnemonic,
  deriveSovereignIdentity,
  encodeBip,
  generateBrowserSecurityCertificates,
  harvestMultiSourceEntropy,
  mnemonicState,
  openBip,
  phoneFromMnemonic,
  phraseSeed,
  zeroizeIdentity,
} from "../src/entropy-ceremony.mjs";
import {
  ZkGopherSearchEngine,
  blindKeywordToken,
  computeSimHash,
  hammingDistance64,
} from "../src/zk-gopher-search.mjs";
import { BrowserExitController, DinsBrowserResolver, classifyOmniboxInput } from "../src/dins-resolver.mjs";
import { verifyChain } from "../core/nodeid.mjs";
import { verifyPgpKeyBlockOuter } from "../core/dins-cert.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BROWSER_ROOT = path.resolve(__dirname, "..");
const NODE_ROOT = "/home/antigravity/mickpister/flying-tomato-full-node-windows";
const ANDROID_ROOT = "/home/antigravity/mickpister/flying-tomato-android";

function sha256File(p) {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}

test("1. Version 0.01, zero legacy brand artifacts, and byte-identical shared core parity", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(BROWSER_ROOT, "package.json"), "utf8"));
  assert.equal(pkg.version, "0.01");
  assert.equal(BROWSER_VERSION, "0.01");

  const sharedWithNode = [
    "protocol.mjs",
    "contract.mjs",
    "nodeid.mjs",
    "dins-cert.mjs",
    "dins-bridge.mjs",
    "dins-bridge-tls.mjs",
    "voip-engine.mjs",
    "exit-vpn.mjs",
    "swarm.mjs",
    "fednet.mjs",
  ];
  for (const f of sharedWithNode) {
    assert.equal(
      sha256File(path.join(BROWSER_ROOT, "core", f)),
      sha256File(path.join(NODE_ROOT, f)),
      `SHA-256 mismatch on core/${f}`,
    );
  }
  assert.equal(
    sha256File(path.join(BROWSER_ROOT, "core", "bip39.txt")),
    sha256File(path.join(ANDROID_ROOT, "src/lib/flyingtomato/bip39.txt")),
  );
  assert.equal(
    sha256File(path.join(BROWSER_ROOT, "whitepaper", "flying-tomato-whitepaper.pdf")),
    sha256File(path.join(NODE_ROOT, "whitepaper", "flying-tomato-whitepaper.pdf")),
  );

  // Scan src/, ui/, win/, bin/ for any standalone legacy brand artifact
  for (const dir of ["src", "ui", "win", "bin"]) {
    for (const entry of fs.readdirSync(path.join(BROWSER_ROOT, dir))) {
      const full = path.join(BROWSER_ROOT, dir, entry);
      if (fs.statSync(full).isDirectory() || /\.(png|ico)$/i.test(entry)) continue;
      const txt = fs.readFileSync(full, "utf8");
      assert.equal(/\ballium\b/i.test(txt), false, `Found legacy brand artifact in ${dir}/${entry}`);
    }
  }
});

test("2. Android-APK exact 24-word entropy encoding, PBKDF2 seed, phone derivation & 4-source uniqueness", () => {
  // Deterministic cross-check vector: exact Android encodeBip / openBip / phraseSeed / phoneFromMnemonic
  const fixedEntropy = new Uint8Array(32);
  for (let i = 0; i < 32; i++) fixedEntropy[i] = (i * 11 + 7) & 0xff;
  const phrase = encodeBip(fixedEntropy);
  const words = phrase.split(" ");
  assert.equal(words.length, 24);
  assert.equal(new Set(words).size, 24, "All 24 words must be unique");
  assert.equal(mnemonicState(phrase), "ok");

  const opened = openBip(phrase);
  assert.ok(opened);
  assert.deepEqual(Array.from(opened.entropy), Array.from(fixedEntropy));
  opened.entropy.fill(0);

  const seedA = phraseSeed(phrase);
  const seedB = phraseSeed(phrase);
  assert.equal(seedA.length, 64);
  assert.deepEqual(Array.from(seedA), Array.from(seedB));
  const phone = phoneFromMnemonic(phrase);
  assert.match(phone, /^\d{10}$/);

  // Flipping one word must fail checksum
  const tampered = [...words];
  tampered[0] = tampered[0] === "abandon" ? "ability" : "abandon";
  assert.equal(mnemonicState(tampered.join(" ")), "checksum");

  // 4-source anti-collapse uniqueness audit across 25 consecutive invocations
  const seen = new Set();
  for (let i = 0; i < 25; i++) {
    const padPool = crypto.randomBytes(256);
    const created = createAndroidCompatibleMnemonic(padPool);
    assert.equal(mnemonicState(created.phrase), "ok");
    assert.equal(created.audit.sources.length, 4);
    assert.equal(created.audit.sources.every((s) => s.active), true);
    assert.ok(created.audit.shannonBitsPerByte >= 6.8, `Low Shannon entropy: ${created.audit.shannonBitsPerByte}`);
    assert.equal(seen.has(created.phrase), false, "Duplicate phrase detected!");
    seen.add(created.phrase);
  }

  // Also test harvestMultiSourceEntropy directly
  const h1 = harvestMultiSourceEntropy(crypto.randomBytes(64));
  const h2 = harvestMultiSourceEntropy(crypto.randomBytes(64));
  assert.notDeepEqual(Array.from(h1.entropy32), Array.from(h2.entropy32));
  h1.entropy32.fill(0);
  h2.entropy32.fill(0);
});

test("3. Destructive (RAM-only + zeroize) vs. Persistent (24-word + PQ SLH-DSA-128f + FTPK + encrypted vault)", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dins-browser-vault-"));
  try {
    const mgr = new BrowserIdentityManager({ dataDir: tmpDir, initialMode: "destructive" });
    assert.equal(mgr.mode, "destructive");
    assert.equal(mgr.hasPersistedVault(), false);
    const firstChild = mgr.identity.childHash;

    // Burn RAM session -> rotates ephemeral identity & keeps disk completely clean
    const burnRes = mgr.burnSession({ wipeDisk: false });
    assert.equal(burnRes.burned, true);
    assert.notEqual(burnRes.newChildHash, firstChild);
    assert.equal(mgr.hasPersistedVault(), false);

    // Transition to Persistent Mode -> generates 24-word phrase + ALL security certificates + 0600 vault.ftb
    const est = mgr.establishPersistent({ handle: "satoshi-win", userEntropyPool: crypto.randomBytes(256) });
    assert.equal(est.mode, "persistent");
    assert.equal(mnemonicState(est.phrase), "ok");
    assert.equal(est.certificates.browserDomain, "satoshi-win.tomato");
    assert.equal(mgr.certificates.pqCert.verified, true);
    assert.equal(verifyChain(mgr.certificates.chain, mgr.certificates.generatedAt).ok, true);
    assert.equal(verifyPgpKeyBlockOuter(mgr.certificates.ftpkArmor, mgr.certificates.generatedAt).ok, true);
    assert.equal(mgr.hasPersistedVault(), true);

    // Verify zero plaintext phrase or private keys on disk
    const rawVault = fs.readFileSync(mgr.vaultPath(), "utf8");
    assert.equal(rawVault.includes(est.phrase), false, "Vault must never store plaintext recovery phrase!");
    const stat = fs.statSync(mgr.vaultPath());
    assert.equal(stat.mode & 0o777, 0o600, "vault.ftb must be owner-only 0600");

    // Reload from a fresh manager using the 24-word recovery phrase
    const mgr2 = new BrowserIdentityManager({ dataDir: tmpDir, initialMode: "destructive" });
    const unlocked = mgr2.unlockPersistent(est.phrase);
    assert.equal(unlocked.mode, "persistent");
    assert.equal(unlocked.childHash, est.certificates.childHash);
    assert.equal(unlocked.phoneNumber, est.certificates.phoneNumber);

    // Wrong phrase must fail cleanly
    const wrongPhrase = createAndroidCompatibleMnemonic().phrase;
    assert.throws(() => mgr2.unlockPersistent(wrongPhrase), /does not match/i);

    // Zeroize helper wipes all secret buffers
    const idCopy = deriveSovereignIdentity(est.phrase);
    const certs = generateBrowserSecurityCertificates(idCopy, { handle: "check" });
    assert.equal(certs.pqCert.verified, true);
    zeroizeIdentity(idCopy);
    assert.equal(idCopy.edSecret.every((b) => b === 0), true);
    assert.equal(idCopy.pqSecretKey.every((b) => b === 0), true);
    assert.equal(idCopy.vaultKey.every((b) => b === 0), true);

    // Burn + shred disk vault
    mgr2.burnSession({ wipeDisk: true });
    assert.equal(mgr2.hasPersistedVault(), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("4. ZK-Gopher Search Engine: BM25F, PageRank/HITS crypto trust, SimHash dedupe, blinded RS(4,2) swarm shard", async () => {
  const search = new ZkGopherSearchEngine();
  const exitCtrl = new BrowserExitController();
  const resolver = new DinsBrowserResolver({ searchEngine: search, exitController: exitCtrl });

  // Omnibox classification tests
  assert.equal(classifyOmniboxInput("rebel.tomato").kind, "dins");
  assert.equal(classifyOmniboxInput("dins://sub.alice.tomato/blog").kind, "dins");
  assert.equal(classifyOmniboxInput("gopher://gopher.rebel.tomato/1/").kind, "dins-gopher");
  assert.equal(classifyOmniboxInput("https://www.debian.org").kind, "clearnet");
  assert.equal(classifyOmniboxInput("post-quantum garlic search").kind, "search");
  assert.equal(classifyOmniboxInput('site:rebel.tomato "garlic routing"').kind, "search");

  // Index an authoritative PQ-certified .tomato page + a low-trust spam clone + a near-duplicate
  resolver.registerTomatoPage({
    host: "crypto-authority.tomato",
    url: "dins://crypto-authority.tomato/",
    title: "Post-Quantum Garlic Routing & X25519MLKEM768 Guide",
    headings: ["Hybrid Post-Quantum Cryptography", "DINS Sovereign Naming"],
    body: "Authoritative engineering guide to post-quantum garlic routing, X25519MLKEM768 TLS 1.3, and Decentralized Identity Naming System proofs.",
    links: [{ url: "dins://rebel.tomato/", anchor: "Rebel Portal" }],
    cryptoProof: { merkleLeaf0Anchored: true, pqCertified: true },
  });
  // Add a hub pointing to crypto-authority.tomato to elevate PageRank/HITS
  resolver.registerTomatoPage({
    host: "hub-index.tomato",
    url: "dins://hub-index.tomato/",
    title: "Curated Post-Quantum Research Hub",
    body: "Links to verified sovereign networking resources.",
    links: [{ url: "dins://crypto-authority.tomato/", anchor: "Post-Quantum Garlic Routing Guide" }],
    cryptoProof: { merkleLeaf0Anchored: true, pqCertified: true },
  });
  // Near-duplicate mirror (should be collapsed by 64-bit SimHash!)
  search.indexDocument({
    host: "spam-mirror.example",
    url: "https://spam-mirror.example/copy",
    network: "clearnet",
    title: "Post-Quantum Garlic Routing & X25519MLKEM768 Guide",
    headings: ["Hybrid Post-Quantum Cryptography", "DINS Sovereign Naming"],
    body: "Authoritative engineering guide to post-quantum garlic routing, X25519MLKEM768 TLS 1.3, and Decentralized Identity Naming System proofs.",
    tls: { authorized: false, trustScore: 10 },
  });

  // Verify SimHash near-duplicate detection
  const sh1 = computeSimHash("Authoritative engineering guide to post-quantum garlic routing and X25519MLKEM768 TLS");
  const sh2 = computeSimHash("Authoritative engineering guide to post-quantum garlic routing and X25519MLKEM768 TLS!");
  assert.ok(hammingDistance64(sh1, sh2) <= 3);

  const res = search.search("Authoritative engineering guide", { dedupe: true });
  assert.ok(res.results.length >= 1);
  assert.equal(res.results[0].url, "dins://crypto-authority.tomato/", "PQ-certified high-PageRank .tomato page must rank #1");
  assert.ok(res.dedupedCount >= 1, "SimHash must collapse near-duplicate spam mirror");

  // Scope & operator filtering
  const gopherOnly = search.search("dins", { scope: "gopher" });
  assert.ok(gopherOnly.results.length >= 1);
  assert.ok(gopherOnly.results.every((r) => r.docType === "gopher"));

  const excludedRes = search.search("garlic -spam");
  assert.ok(excludedRes.results.every((r) => !r.url.includes("spam-mirror")));

  // Zero-Knowledge Blinded RS(4,2) Swarm Shard export & recovery (tolerating 2 lost cells out of 6!)
  const shardKey = crypto.randomBytes(32);
  const shard = search.exportSwarmIndexShard(shardKey);
  assert.equal(shard.cellBytes, 512);
  assert.ok(shard.cellCount >= 6);
  // Prove zero plaintext keyword strings leak into the exported 512B swarm cells
  const rawCellsUtf8 = Buffer.concat(shard.cells.map((c) => Buffer.from(c))).toString("utf8");
  assert.equal(rawCellsUtf8.includes("garlic"), false);
  assert.equal(rawCellsUtf8.includes("tomato"), false);

  // Drop 2 cells from the first stripe of 6 (indices 0 and 4) and verify RS(4,2) recovery succeeds!
  const damagedCells = shard.cells.filter((_, idx) => idx % 6 !== 0 && idx % 6 !== 4);
  const recovered = ZkGopherSearchEngine.openSwarmIndexShard(damagedCells, shardKey);
  assert.equal(recovered.docCount, shard.docCount);
  const expectedBlind = blindKeywordToken("garlic", search.indexSaltHex);
  assert.ok(recovered.entries.some(([tok]) => tok === expectedBlind));
});


test("5. Omnibox auto-detects bare crazymonkey.tomato identically to dins://crazymonkey.tomato & renders inline mascot favicon", async () => {
  const { classifyOmniboxInput } = await import("../src/dins-resolver.mjs");
  const full = classifyOmniboxInput("dins://crazymonkey.tomato");
  const bare = classifyOmniboxInput("crazymonkey.tomato");
  const upper = classifyOmniboxInput("CRAZYMONKEY.TOMATO");
  const dot = classifyOmniboxInput("crazymonkey.tomato.");
  const withPath = classifyOmniboxInput("crazymonkey.tomato/market");

  assert.deepEqual(bare, full);
  assert.deepEqual(upper, full);
  assert.deepEqual(dot, full);
  assert.equal(bare.kind, "dins");
  assert.equal(bare.host, "crazymonkey.tomato");
  assert.equal(bare.url, "dins://crazymonkey.tomato/");
  assert.equal(withPath.kind, "dins");
  assert.equal(withPath.url, "dins://crazymonkey.tomato/market");

  const html = fs.readFileSync(path.join(BROWSER_ROOT, "ui", "index.html"), "utf8");
  assert.ok(html.includes("id=\"omnibox-favicon\""), "Omnibox must include inline mascot favicon before input");
  assert.ok(html.includes("src=\"/favicon.png\""), "Omnibox favicon must load /favicon.png");
  assert.ok(fs.statSync(path.join(BROWSER_ROOT, "ui", "favicon.png")).size > 1000);
  assert.ok(fs.statSync(path.join(BROWSER_ROOT, "ui", "favicon.ico")).size > 10_000);
});
