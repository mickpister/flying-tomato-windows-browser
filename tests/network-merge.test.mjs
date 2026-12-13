import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";

// Import the REAL full-node federation engine straight from `flying-tomato-full-node`!
import { createFederation as createRealFullNodeFederation } from "../../flying-tomato-full-node-windows/fednet.mjs";
import { stripe as stripeSwarm } from "../core/swarm.mjs";
import { cellName, parseCellName, seedAnswer, verifyChain } from "../core/nodeid.mjs";
import {
  GENESIS_FLOOR_MS,
  MERKLE_GENESIS_ROOT,
  cosignEpochCert,
  deriveStoragePathway,
  dinsDagKeys,
  entangleDins,
  makeEpochKeyringCert,
  makePrivateDinsSwitch,
  makePublicDinsListing,
  storageCommitmentOf,
  verifyDagMerkleProof,
} from "../core/dins-cert.mjs";
import { createDinsBrowserApp } from "../src/browser-server.mjs";
import {
  deriveSovereignIdentity,
  generateBrowserSecurityCertificates,
  createAndroidCompatibleMnemonic,
} from "../src/entropy-ceremony.mjs";

function makeValidI2pDest(tag) {
  const raw = crypto.createHash("sha512").update(`test-i2p-dest|${tag}`).digest();
  return Buffer.concat([raw, raw, raw, raw, raw, raw]).subarray(0, 387).toString("base64").replace(/\+/g, "-").replace(/\//g, "~");
}

test("Live Bidirectional Network Merge: flying-tomato-full-node-windows <-> flying-tomato-windows-browser via exact fednet.mjs protocol", async () => {
  const tmpFullNode = fs.mkdtempSync(path.join(os.tmpdir(), "ft-real-fullnode-"));
  const tmpBrowser = fs.mkdtempSync(path.join(os.tmpdir(), "ft-dins-browser-"));

  // 1. Spin up a REAL flying-tomato-full-node federation instance
  const fnSecret = crypto.randomBytes(32);
  const fnKeys = {
    edSecret: bytesToHex(fnSecret),
    edPub: bytesToHex(ed25519.getPublicKey(fnSecret)),
  };
  const fnDest = makeValidI2pDest("real-linux-full-node");

  // Give the real full node a real 6-cell RS(4,2) 512B swarm piece so seeding challenges verify cleanly
  const fnCells = new Map();
  const fnCellIndex = new Map();
  const samplePayload = utf8ToBytes("Flying Tomato v0.01 sovereign swarm piece for full-node seeding challenge.");
  const swarmCells = stripeSwarm(samplePayload);
  const pieceId = bytesToHex(sha256(samplePayload));
  for (let i = 0; i < swarmCells.length; i++) {
    const name = cellName(pieceId, 0, i);
    fnCells.set(name, swarmCells[i]);
    if (!fnCellIndex.has(pieceId)) fnCellIndex.set(pieceId, new Set());
    fnCellIndex.get(pieceId).add(name);
  }

  // Simulated I2P SAM router connecting the real full node and the DINS browser over exact HTTP routes
  let browserApp = null;
  let fullNodeFed = null;
  const wireTrace = [];

  const dispatchToFullNode = (method, reqPath, body) => {
    wireTrace.push({ to: "full-node", method, path: reqPath, mode: body?.mode || null });
    if (method === "POST" && reqPath === "/v1/discover") {
      if (body.mode === "join") return fullNodeFed.onJoin(body);
      if (body.mode === "have") return fullNodeFed.have(body.since || 0);
      if (body.mode === "get") return fullNodeFed.get(body.ids || []);
      if (body.mode === "chain") return { chain: fullNodeFed.nodeChain(body.nodePub) };
      if (body.mode === "path") return fullNodeFed.pathOf(body.id);
    }
    if (method === "POST" && reqPath === "/v1/seed/list") {
      if (body.mode === "claims") {
        return {
          nodePub: fullNodeFed.identity().nodePub,
          pieces: [...fnCellIndex.entries()].map(([id, set]) => ({ id, cells: [...set] })),
        };
      }
      if (body.mode === "challenge") {
        const answers = (body.cells || []).map((n) => (fnCells.has(n) ? seedAnswer(body.nonce, fnCells.get(n)) : null));
        const reply = { nonce: body.nonce, answers };
        return { ...reply, hello: fullNodeFed.hello(reply) };
      }
    }
    if (method === "GET" && reqPath.startsWith("/v1/swarm/")) {
      const id = reqPath.slice("/v1/swarm/".length);
      const names = [...(fnCellIndex.get(id) || [])];
      return { cells: names.map((n) => bytesToHex(fnCells.get(n))) };
    }
    throw new Error(`Unhandled full-node route: ${method} ${reqPath}`);
  };

  const dispatchToBrowser = (method, reqPath, body) => {
    wireTrace.push({ to: "browser", method, path: reqPath, mode: body?.mode || null });
    if (method === "POST" && reqPath === "/v1/discover") {
      return browserApp.networkMerge.handleFullNodeDiscover(body);
    }
    if (method === "POST" && reqPath === "/v1/seed/list") {
      return browserApp.networkMerge.handleSeedList(body);
    }
    if (method === "GET" && reqPath.startsWith("/v1/swarm/")) {
      const id = reqPath.slice("/v1/swarm/".length);
      const names = [...(browserApp.networkMerge.cellIndex.get(id) || [])];
      return { cells: names.map((n) => bytesToHex(browserApp.networkMerge.cellStore.get(n))) };
    }
    throw new Error(`Unhandled browser route: ${method} ${reqPath}`);
  };

  const meshDialer = {
    async http(dest, method, reqPath, body = null) {
      if (dest === fnDest) return dispatchToFullNode(method, reqPath, body);
      if (browserApp && dest === browserApp.networkMerge.localDestination) {
        return dispatchToBrowser(method, reqPath, body);
      }
      throw new Error(`Unknown I2P destination: ${dest}`);
    },
  };

  try {
    fullNodeFed = createRealFullNodeFederation({
      DATA: tmpFullNode,
      keys: fnKeys,
      destination: () => fnDest,
      dialer: () => meshDialer,
      cells: {
        index: () => fnCellIndex,
        read: (name) => fnCells.get(name) || null,
      },
    });

    // 2. Publish a real multi-signed certified `.tomato` DINS record (`alice-mesh.tomato`, depth 0)
    //    AND an independent clean root domain (`digitalproducts.tomato`, depth 0) owned under `@alice-mesh`'s
    //    cryptographic parental key (`parentalHash` + `childHash`) with ZERO forced subdomain prefix!
    const alicePhrase = createAndroidCompatibleMnemonic().phrase;
    const aliceId = deriveSovereignIdentity(alicePhrase);
    const aliceCerts = generateBrowserSecurityCertificates(aliceId, {
      handle: "alice-mesh",
      now: Math.max(Date.now(), GENESIS_FLOOR_MS + 5000),
    });
    assert.equal(aliceCerts.browserDomain, "alice-mesh.tomato");
    const multiSignedCert = cosignEpochCert(aliceCerts.epochKeyringCert, {
      cosignerEdSecret: fnKeys.edSecret,
      cosignerEdPub: fnKeys.edPub,
      role: "introducer",
      ts: aliceCerts.generatedAt,
    });
    const pubOut = fullNodeFed.publish("dins-cert", multiSignedCert, { now: aliceCerts.generatedAt });
    assert.equal(pubOut.ok, true, `Full node failed to publish dins-cert: ${pubOut.why}`);

    // Also bind clean top-level `digitalproducts.tomato` under `@alice-mesh`'s cryptographic parental key!
    const aliceParental = aliceCerts.epochKeyringCert.parental;
    const dpItem = entangleDins({
      kind: "hosted",
      name: "digitalproducts",
      label: "digitalproducts",
      parentDins: "",
      parentalHash: aliceParental.parentalHash,
      childHash: aliceId.childHash,
      rootCert: aliceParental.rootCert,
    });
    assert.equal(dpItem.address, "digitalproducts.tomato");
    assert.equal(dpItem.depth, 0);
    const dpPathway = deriveStoragePathway(aliceId.vaultKey, dpItem, 0);
    const dpCert = cosignEpochCert(
      makeEpochKeyringCert({
        parental: aliceParental,
        item: dpItem,
        epoch: 0,
        epochAt: aliceCerts.generatedAt,
        rootCert: aliceParental.rootCert,
        childHash: aliceId.childHash,
        signerEdSecret: bytesToHex(aliceId.edSecret),
        signerEdPub: aliceId.edPubHex,
        storageKeyCommitment: storageCommitmentOf(dpPathway, dpItem, 0),
        ts: aliceCerts.generatedAt,
      }),
      {
        cosignerEdSecret: fnKeys.edSecret,
        cosignerEdPub: fnKeys.edPub,
        role: "introducer",
        ts: aliceCerts.generatedAt,
      },
    );
    dpPathway.fill(0);
    const dpPubOut = fullNodeFed.publish("dins-cert", dpCert, { now: aliceCerts.generatedAt });
    assert.equal(dpPubOut.ok, true, `Full node failed to publish digitalproducts.tomato: ${dpPubOut.why}`);

    // 3. Boot flying-tomato-windows-browser with the shared mesh dialer
    browserApp = createDinsBrowserApp({
      port: 0,
      dataDir: tmpBrowser,
      initialMode: "destructive",
      federationDialer: meshDialer,
    });
    // Give the browser a 6-cell swarm piece too so bidirectional seeding challenges pass both ways
    for (let i = 0; i < swarmCells.length; i++) {
      browserApp.networkMerge.putSwarmCell(cellName(pieceId, 0, i), swarmCells[i]);
    }
    const browserDest = browserApp.networkMerge.localDestination;

    // 4. Browser merges with the Full Node using EXACT full-node `fednet.joinAndSync`!
    const mergeRes = await browserApp.networkMerge.joinAndSync([fnDest]);
    assert.equal(mergeRes.ok, true);
    assert.equal(mergeRes.status.usesExactFednet, undefined); // raw fed.status()
    assert.equal(mergeRes.status.standalone, false);

    // Verify wire trace proves the browser executed the EXACT full-node merge sequence:
    // join -> have -> get -> seed/list claims -> seed/list challenge!
    const toFullNodeModes = wireTrace.filter((t) => t.to === "full-node").map((t) => `${t.path}:${t.mode}`);
    assert.ok(toFullNodeModes.includes("/v1/discover:join"), "Browser must send mode=join with signed epoch chain + bound PCH bulb");
    assert.ok(toFullNodeModes.includes("/v1/discover:have"), "Browser must paginate mode=have in topological seq order");
    assert.ok(toFullNodeModes.includes("/v1/discover:get"), "Browser must pull content-addressed records via mode=get");
    assert.ok(toFullNodeModes.includes("/v1/seed/list:claims"), "Browser must query peer swarm claims");
    assert.ok(toFullNodeModes.includes("/v1/seed/list:challenge"), "Browser must challenge peer 512B swarm cells");

    // Verify browser's peer table shows full node verified, epoch chain valid, and swarm seeding passed!
    const peerRow = mergeRes.status.list.find((p) => p.dest === fnDest);
    assert.ok(peerRow, "Full node peer must appear in browser peer table");
    assert.equal(peerRow.ok, true, `Peer sync failed: ${peerRow.error}`);
    assert.equal(peerRow.nodePub, fnKeys.edPub);
    assert.equal(peerRow.seeded?.ok, true, `Swarm seeding challenge failed: ${peerRow.seeded?.reason}`);

    // 5. Verify both clean root `.tomato` domains merged into the browser's local Merkle-DAG
    //    with independently verifiable Leaf-0 MERKLE_GENESIS_ROOT inclusion proofs!
    const dagResolved = browserApp.networkMerge.resolveDinsFromDag("alice-mesh.tomato");
    assert.ok(dagResolved, "Merged alice-mesh.tomato must resolve from browser's local fednet Merkle-DAG");
    assert.equal(dagResolved.merkleProofValid, true);
    assert.equal(dagResolved.merkleGenesisRoot, MERKLE_GENESIS_ROOT);
    const independentCheck = verifyDagMerkleProof(dagResolved.merkle.proof, {
      expectedAnchor: MERKLE_GENESIS_ROOT,
      expectedRoot: dagResolved.merkle.root,
    });
    assert.equal(independentCheck.ok, true);

    const dpResolved = browserApp.networkMerge.resolveDinsFromDag("digitalproducts.tomato");
    assert.ok(dpResolved, "Merged digitalproducts.tomato must resolve from browser's local fednet Merkle-DAG");
    assert.equal(dpResolved.merkleProofValid, true);
    assert.equal(dpResolved.visibility, "private");

    // 6. Verify Private-by-Default vs. Opt-In Public Searchable DINS visibility across Full Node <-> Browser!
    //    (a) Initially `digitalproducts.tomato` has NO `dins-public` opt-in -> MUST be Private (exact-address-only):
    //        navigating by exact address resolves cleanly with zero meta-dialogue, and NEVER leaks into ZK-Gopher Search!
    const nav = await browserApp.resolver.navigate("dins://digitalproducts.tomato/");
    assert.equal(nav.kind, "dins-page");
    assert.equal(nav.host, "digitalproducts.tomato");
    assert.equal(nav.title, "digitalproducts.tomato");
    assert.equal(nav.visibility, "private");
    assert.equal(nav.cryptoProof.resolvedVia, "local-fednet-merkle-dag");
    assert.equal(nav.cryptoProof.merkleLeaf0Anchored, true);

    assert.equal(browserApp.networkMerge.publicDinsDirectory().entries.length, 0);
    const privateSearchMiss = browserApp.searchEngine.search("digitalproducts");
    assert.equal(
      privateSearchMiss.results.some((r) => r.host === "digitalproducts.tomato"),
      false,
      "Private-by-default .tomato domain must NEVER appear in ZK-Gopher Search!",
    );

    //    (b) Alice explicitly opts `digitalproducts.tomato` IN to Public Searchable (`makePublicDinsListing`) -> Browser syncs ->
    //        immediately appears in `mesh.publicDirectory` AND auto-indexes into ZK-Gopher Search (while `alice-mesh.tomato` stays Private)!
    const aliceSelf = { edSecret: bytesToHex(aliceId.edSecret), edPub: aliceId.edPubHex };
    const pubListing = makePublicDinsListing(aliceSelf, dpCert, {
      title: "Digital Products",
      summary: "Peer-to-peer digital catalog",
      keywords: ["digitalproducts", "catalog"],
      ts: aliceCerts.generatedAt + 1000,
    });
    const pubListingOut = fullNodeFed.publish("dins-public", pubListing, { now: aliceCerts.generatedAt + 1000 });
    assert.equal(pubListingOut.ok, true, `Full node failed to publish dins-public: ${pubListingOut.why}`);
    await browserApp.networkMerge.syncAll(aliceCerts.generatedAt + 1500);

    const pubDirRes = browserApp.networkMerge.publicDinsDirectory({ query: "catalog" });
    assert.equal(pubDirRes.entries.length, 1);
    assert.equal(pubDirRes.entries[0].address, "digitalproducts.tomato");
    const publicSearchHit = browserApp.searchEngine.search("catalog");
    assert.ok(
      publicSearchHit.results.some((r) => r.host === "digitalproducts.tomato"),
      "Opt-in Public Searchable .tomato domain must automatically index into ZK-Gopher Search!",
    );
    assert.equal(
      browserApp.searchEngine.search("alice-mesh").results.some((r) => r.host === "alice-mesh.tomato"),
      false,
      "Unlisted alice-mesh.tomato must remain private and unindexed!",
    );

    //    (c) Alice switches `digitalproducts.tomato` back to Private (`makePrivateDinsSwitch`, zero plaintext!) -> Browser syncs ->
    //        immediately purged from BOTH `publicDirectory` AND ZK-Gopher Search while staying resolvable by exact address!
    const privSwitch = makePrivateDinsSwitch(aliceSelf, "digitalproducts.tomato", {
      ts: aliceCerts.generatedAt + 5000,
    });
    assert.equal(JSON.stringify(privSwitch).includes("digitalproducts.tomato"), false);
    const swOut = fullNodeFed.publish("dins-public", privSwitch, { now: aliceCerts.generatedAt + 5000 });
    assert.equal(swOut.ok, true);
    await browserApp.networkMerge.syncAll(aliceCerts.generatedAt + 5500);

    assert.equal(browserApp.networkMerge.publicDinsDirectory().entries.length, 0);
    const purgedSearchMiss = browserApp.searchEngine.search("catalog");
    assert.equal(
      purgedSearchMiss.results.some((r) => r.host === "digitalproducts.tomato"),
      false,
      "Switching back to Private must immediately purge the domain from ZK-Gopher Search!",
    );
    const stillExactResolvable = browserApp.networkMerge.resolveDinsFromDag("digitalproducts.tomato");
    assert.ok(stillExactResolvable);
    assert.equal(stillExactResolvable.visibility, "private");

    // 7. Reverse direction: Real Full Node joins and merges FROM the Browser over the browser's full-node wire routes!
    fullNodeFed.setPeers({ add: [browserDest], standalone: false });
    const fnSync = await fullNodeFed.sync();
    const browserPeerOnFn = fnSync.list.find((p) => p.dest === browserDest);
    assert.ok(browserPeerOnFn, "Browser must appear as a valid peer on the Full Node");
    assert.equal(browserPeerOnFn.ok, true, `Full node sync from browser failed: ${browserPeerOnFn.error}`);
    assert.equal(browserPeerOnFn.seeded?.ok, true, `Reverse swarm seeding challenge failed: ${browserPeerOnFn.seeded?.reason}`);
    assert.equal(verifyChain(fullNodeFed.nodeChain(browserApp.identityManager.identity.edPubHex)).ok, true);

    // 8. Destructive Mode Burn wipes the owner-locked ephemeral `%TEMP%` federation directory cleanly!
    const ephDirBefore = browserApp.networkMerge.ephemeralDir;
    assert.ok(ephDirBefore && fs.existsSync(ephDirBefore));
    await browserApp.dispatchAction("identity.burn", { wipeDisk: false });
    assert.equal(fs.existsSync(ephDirBefore), false, "Destructive burn must delete previous ephemeral fednet dir!");
  } finally {
    if (browserApp) await browserApp.stop();
    fs.rmSync(tmpFullNode, { recursive: true, force: true });
    fs.rmSync(tmpBrowser, { recursive: true, force: true });
  }
});
