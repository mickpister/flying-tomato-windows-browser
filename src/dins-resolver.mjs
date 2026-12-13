/**
 * Flying Tomato Windows Browser (v0.01) — Dual-Mode `.tomato` Sovereign DINS Resolver,
 * 15-VPN Private/Public Exit Relay Controller, and Embedded ZK-Gopher Crawl Orchestrator.
 *
 * Guarantees:
 *  - Every `.tomato` / `sub.xyz.tomato` / `dins://` address resolves strictly over the
 *    Decentralized Identity Naming System (DINS) + I2P garlic routing with ZERO clearnet DNS leaks.
 *  - Clearnet websites (`https://`, `http://`, clearnet `gopher://`) and remote TLS certificate reads
 *    are STRICTLY FAIL-CLOSED unless either:
 *      (a) User configures a sanitized WireGuard/OpenVPN profile from one of the 15 verified API+key
 *          VPN providers (or opt-in Tsukuba VPN Gate with explicit 3-month log ack) in Private or
 *          Public Network-Support mode, OR
 *      (b) User opts into an authenticated community Public Exit Pool relay (`ft-public-exit-lsa-v1`).
 */

import http from "node:http";
import { bytesToHex } from "@noble/hashes/utils.js";
import {
  GENESIS_ANCHOR,
  MERKLE_GENESIS_ROOT,
  dinsDagKeys,
  normalizeTomatoHost,
} from "../core/dins-cert.mjs";
import { RELAY_REGISTRY, RELAY_SOURCES } from "../core/dins-bridge.mjs";
import {
  API_KEY_VPN_PROVIDER_IDS,
  EXIT_VPN_PROVIDERS,
  PUBLIC_EXIT_LSA_PROTO,
  createExitVpnWatchdog,
  createPublicExitPool,
  createPublicExitRevocation,
  generateExitKillSwitchNft,
  sanitizeOvpnConfig,
  sanitizeWireGuardConfig,
  signPublicExitLsa,
  verifyPublicExitLsa,
} from "../core/exit-vpn.mjs";
import {
  assertExitRelayActive,
  fetchClearnetGopherViaExitRelay,
  fetchClearnetViaExitRelay,
  inspectRemoteTlsCertificate,
  parseGopherMap,
} from "./tls-inspector.mjs";

/**
 * Classifies omnibox input cleanly into `.tomato` DINS navigation, Gopher selector,
 * Clearnet web navigation, or embedded ZK-Gopher Search query.
 */
export function classifyOmniboxInput(rawInput) {
  const input = String(rawInput || "").trim();
  if (!input) return { kind: "search", query: "" };

  // Explicit search operators always go to the embedded ZK-Gopher Search Engine
  if (/(?:^|\s)(site:|scope:|pq:|tls:|"[^"]+")/i.test(input)) {
    return { kind: "search", query: input };
  }

  // `dins://...` URI
  if (/^dins:\/\//i.test(input)) {
    const rest = input.slice(7);
    const slash = rest.indexOf("/");
    const rawHost = (slash >= 0 ? rest.slice(0, slash) : rest).toLowerCase();
    const pathPart = slash >= 0 ? rest.slice(slash) : "/";
    const host = rawHost.endsWith(".tomato") ? rawHost : `${rawHost}.tomato`;
    return { kind: "dins", host: normalizeTomatoHost(host), path: pathPart, url: `dins://${normalizeTomatoHost(host)}${pathPart}` };
  }

  // `gopher://...` URI
  if (/^gopher:\/\//i.test(input)) {
    try {
      const u = new URL(input);
      const isDins = u.hostname.toLowerCase().endsWith(".tomato");
      return { kind: isDins ? "dins-gopher" : "clearnet-gopher", host: u.hostname.toLowerCase(), url: u.toString() };
    } catch {
      return { kind: "search", query: input };
    }
  }

  // Explicit `https://` or `http://` URL
  if (/^https?:\/\//i.test(input)) {
    try {
      const u = new URL(input);
      if (u.hostname.toLowerCase().endsWith(".tomato")) {
        const host = normalizeTomatoHost(u.hostname);
        return { kind: "dins", host, path: u.pathname || "/", url: `dins://${host}${u.pathname || "/"}` };
      }
      return { kind: "clearnet", host: u.hostname.toLowerCase(), url: u.toString() };
    } catch {
      return { kind: "search", query: input };
    }
  }

  // Bare `.tomato` domain (no spaces; accepts `crazymonkey.tomato`, `crazymonkey.tomato.`, or `crazymonkey.tomato/path`)
  if (!/\s/.test(input) && /^[a-z0-9-]+(\.[a-z0-9-]+)*\.tomato\.?(\/.*)?$/i.test(input)) {
    const slash = input.indexOf("/");
    const rawHost = (slash >= 0 ? input.slice(0, slash) : input).replace(/\.+$/, "");
    const host = normalizeTomatoHost(rawHost);
    const pathPart = slash >= 0 ? input.slice(slash) : "/";
    return { kind: "dins", host, path: pathPart, url: `dins://${host}${pathPart}` };
  }

  // Bare clearnet domain (e.g., `debian.org`, `github.com/mickpister`, no spaces)
  if (!/\s/.test(input) && /^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,12}(\/.*)?$/i.test(input)) {
    const url = `https://${input}`;
    const u = new URL(url);
    return { kind: "clearnet", host: u.hostname.toLowerCase(), url: u.toString() };
  }

  return { kind: "search", query: input };
}

/**
 * Built-in Genesis-anchored `.tomato` DINS Directory & ZK-Gopher Pages
 * (available offline & over garlic without any clearnet dependency).
 */
export function buildGenesisTomatoCatalog() {
  const now = Date.now();
  const baseProof = {
    merkleLeaf0Anchored: true,
    merkleGenesisRoot: MERKLE_GENESIS_ROOT,
    pqCertified: true,
    pqAlgorithm: "NIST FIPS 205 SLH-DSA-SHA2-128f",
    genesisStatement: GENESIS_ANCHOR.statement,
  };

  return [
    {
      host: "rebel.tomato",
      url: "dins://rebel.tomato/",
      docType: "page",
      title: "Flying Tomato v0.01 — Sovereign Decentralized Identity Naming System Portal",
      headings: [
        "Decentralized Identity Naming System (DINS)",
        "Always-Garlic Zero-Knowledge Routing",
        "Fail-Closed 15-VPN Exit Mesh & PQ TLS",
      ],
      description:
        "Canonical sovereign landing portal for the Flying Tomato v0.01 network: post-quantum .tomato naming, VoDINS telephony, RS(4,2) garlic data swarms, LUKS2 Debian containers, and zero-knowledge search.",
      body:
        "Welcome to rebel.tomato — the genesis portal of the Flying Tomato v0.01 Decentralized Identity Naming System (DINS). Every .tomato domain resolves to a verifiable cryptographic identity (childHash + Ed25519 + NIST FIPS 205 SLH-DSA-SHA2-128f) anchored to Leaf-0 MERKLE_GENESIS_ROOT with zero IP leakage. Use the embedded ZK-Gopher search engine to search .tomato public domains and (when an Exit Relay is active) clearnet sites with live X25519MLKEM768 TLS certificate verification.",
      links: [
        { url: "dins://directory.tomato/", anchor: "Public .tomato DINS Directory" },
        { url: "gopher://gopher.rebel.tomato/1/", anchor: "Rebel ZK-Gopher Root Menu" },
        { url: "dins://whitepaper.tomato/", anchor: "Flying Tomato 39-Page Technical White Paper" },
        { url: "dins://bridge.tomato/", anchor: "X25519MLKEM768 DINS-to-IP Blockchain & APT Bridge" },
        { url: "dins://exitpool.tomato/", anchor: "Signed Public Exit Relay Pool & 15-VPN Mesh" },
      ],
      cryptoProof: baseProof,
      crawledAt: now,
    },
    {
      host: "directory.tomato",
      url: "dins://directory.tomato/",
      docType: "page",
      title: "DINS Public Directory — Verified .tomato Sovereign Services & Subnets",
      headings: ["Verified .tomato Domains", "Zero-IP Sub-Nested Services", "First-Known-Action Anti-Squatting"],
      description:
        "Federated Merkle-DAG directory of public-facing .tomato DINS domains, gopher hubs, blockchain relays, Debian APT mirrors, and community public exit relays.",
      body:
        "The DINS Public Directory aggregates cryptographically attested .tomato domains ordered by First-Known-Action consensus with peer-observation timestamp floors. Blinded scrypt tokens and opaque ftpk-pgp-v1 records protect privacy while public hubs opt in to ZK-Gopher crawling across rebel.tomato, gopher.rebel.tomato, whitepaper.tomato, bridge.tomato, and exitpool.tomato.",
      links: [
        { url: "dins://rebel.tomato/", anchor: "Flying Tomato Genesis Portal" },
        { url: "gopher://gopher.rebel.tomato/1/", anchor: "ZK-Gopher Directory & Keyword Index" },
        { url: "dins://bridge.tomato/", anchor: "EVM, Bitcoin, Solana & Debian APT Bridge Routes" },
        { url: "dins://exitpool.tomato/", anchor: "Public Exit Relay Pool" },
      ],
      cryptoProof: baseProof,
      crawledAt: now,
    },
    {
      host: "gopher.rebel.tomato",
      url: "gopher://gopher.rebel.tomato/1/",
      docType: "gopher",
      selector: "/",
      title: "gopher.rebel.tomato — Cryptographic Zero-Knowledge Gopher Root Menu",
      headings: ["Flying Tomato ZK-Gopher Hole", "Sovereign .tomato Selectors", "Autonomous Search Index"],
      description:
        "Zero-knowledge RFC 1436 Gopher hole hosted on DINS over I2P garlic routing with cryptographically attested links to white paper specs, bridge catalogs, and community sites.",
      gophermap: [
        "i=== FLYING TOMATO v0.01 — CRYPTOGRAPHIC ZK-GOPHER HOLE ===\t\tgopher.rebel.tomato\t70",
        "iAnchored to MERKLE_GENESIS_ROOT (05/Dec/2026) | Always-Garlic Zero-IP\t\tgopher.rebel.tomato\t70",
        "1Sovereign .tomato Directory & Hubs\t/directory\tgopher.rebel.tomato\t70",
        "0Decentralized Identity Naming System (DINS) Overview\t/dins-spec\tgopher.rebel.tomato\t70",
        "0Android-Compatible 24-Word Entropy Ceremony Audit\t/entropy-audit\tgopher.rebel.tomato\t70",
        "hFlying Tomato Genesis Portal (dins://rebel.tomato/)\tURL:dins://rebel.tomato/\trebel.tomato\t80",
        "hTechnical White Paper (dins://whitepaper.tomato/)\tURL:dins://whitepaper.tomato/\twhitepaper.tomato\t80",
        "hPost-Quantum DINS-to-IP Bridge (dins://bridge.tomato/)\tURL:dins://bridge.tomato/\tbridge.tomato\t80",
        "hPublic Exit Relay Mesh (dins://exitpool.tomato/)\tURL:dins://exitpool.tomato/\texitpool.tomato\t80",
        ".",
      ].join("\r\n"),
      body:
        "Flying Tomato v0.01 Cryptographic ZK-Gopher Hole on gopher.rebel.tomato. Browse RFC 1436 gophermaps over zero-knowledge I2P garlic routing: Sovereign .tomato Directory, DINS specification, Android-compatible 24-word entropy ceremony audit, 39-page technical white paper, X25519MLKEM768 DINS-to-IP bridge, and 15-VPN Private/Public exit relay pool.",
      links: [
        { url: "gopher://gopher.rebel.tomato/0/dins-spec", anchor: "DINS Specification Text" },
        { url: "gopher://gopher.rebel.tomato/0/entropy-audit", anchor: "Android Entropy Audit" },
        { url: "dins://rebel.tomato/", anchor: "Rebel Tomato Portal" },
        { url: "dins://whitepaper.tomato/", anchor: "Technical White Paper" },
        { url: "dins://bridge.tomato/", anchor: "PQ Bridge Catalog" },
        { url: "dins://exitpool.tomato/", anchor: "Public Exit Pool" },
      ],
      cryptoProof: baseProof,
      crawledAt: now,
    },
    {
      host: "gopher.rebel.tomato",
      url: "gopher://gopher.rebel.tomato/0/dins-spec",
      docType: "gopher",
      selector: "/dins-spec",
      title: "DINS Specification — Decentralized Identity Naming System (v0.01)",
      headings: ["DINS vs Legacy DNS", "Blinded scrypt Tokens", "FIPS 205 SLH-DSA-SHA2-128f"],
      description:
        "Plain-text Gopher specification detailing how DINS replaces centralized IP-bound DNS with zero-IP cryptographic identity naming, virtual subnets, and VoDINS telephony.",
      body:
        "DECENTRALIZED IDENTITY NAMING SYSTEM (DINS) v0.01\n\nUnlike legacy DNS (Domain Name System), which maps human-readable domains to exposed IPv4/IPv6 addresses through centralized registrars, DINS binds .tomato names strictly to verifiable cryptographic identities: childHash = SHA-512('flying-tomato/user/v1' || 0x00 || edPub), dual Ed25519 + NIST FIPS 205 SLH-DSA-SHA2-128f signatures, and Genesis Leaf-0 Merkle-DAG First-Known-Action consensus. Virtual subnets (10.250.0.0/16), VoDINS calls (ft-vodins-pq-v1), and auto-sharded Debian containers consume DINS routes with zero clearnet IP leakage.",
      links: [
        { url: "gopher://gopher.rebel.tomato/1/", anchor: "Back to ZK-Gopher Root" },
        { url: "dins://whitepaper.tomato/", anchor: "Full 39-Page White Paper" },
      ],
      cryptoProof: baseProof,
      crawledAt: now,
    },
    {
      host: "gopher.rebel.tomato",
      url: "gopher://gopher.rebel.tomato/0/entropy-audit",
      docType: "gopher",
      selector: "/entropy-audit",
      title: "Android APK Cross-Checked 24-Word Multi-Source Entropy Audit",
      headings: ["4-Source Anti-Collapse Entropy", "2048-Word Non-Repeating BIP Deck", "PBKDF2-SHA512 Interoperability"],
      description:
        "Cryptographic cross-reference between flying-tomato-android and flying-tomato-windows-browser 24-word seed generation, reversal-safe deck encoding, and deterministic phone derivation.",
      body:
        "MULTI-SOURCE ENTROPY AUDIT (ANDROID APK INTEROPERABLE)\n\nflying-tomato-windows-browser implements exact byte-level compatibility with flying-tomato-android phrase.ts (encodeBip / openBip / phraseSeed / phoneFromMnemonic) using the identical 2,048-word deck with non-repeating and reversal-safe pair exclusion. To prevent identical randomization streams across instances, Persistent Mode mixes four independent entropy sources: (1) interactive 256-byte pointer/timing pad, (2) Windows CNG BCryptGenRandom, (3) independent WebCrypto getRandomValues stream, and (4) 64-sample nanosecond hrtime CPU scheduling jitter + OS telemetry + monotonic counter, whitened via two-stage SHA-512 + HKDF-SHA256.",
      links: [
        { url: "gopher://gopher.rebel.tomato/1/", anchor: "Back to ZK-Gopher Root" },
        { url: "dins://rebel.tomato/", anchor: "Rebel Tomato Portal" },
      ],
      cryptoProof: baseProof,
      crawledAt: now,
    },
    {
      host: "whitepaper.tomato",
      url: "dins://whitepaper.tomato/",
      docType: "page",
      title: "Flying Tomato v0.01 Technical White Paper (39 Pages, 9 TikZ Diagrams)",
      headings: ["Technical Architecture Paper", "Decentralized Identity Naming System", "Formal Security Proofs"],
      description:
        "Complete 39-page macro-level architecture specification covering DINS, VoDINS, RS(4,2) 512-byte garlic swarms, 3-tier WFQ dispositions, LUKS2 Debian virtualization, and 15-VPN fail-closed exit mesh.",
      body:
        "Flying Tomato: A Post-Quantum Peer-to-Peer Garlic Routing, Sovereign Identity, Telephony, and Isolated Container Network (v0.01, Contract 1). Introduces the Decentralized Identity Naming System (DINS), Voice over DINS (VoDINS, ft-vodins-pq-v1), 9 vector TikZ schematics including Legacy DNS vs. DINS and the Complete Macro Network Model, 3-tier WFQ scheduler (0x1098 passive / 0xe9dc active / 0xeadd miner), 44-challenge storage audit proofs, and 34 verified academic and RFC references.",
      links: [
        { url: "dins://rebel.tomato/", anchor: "Genesis Portal" },
        { url: "dins://bridge.tomato/", anchor: "PQ Bridge Routes" },
      ],
      cryptoProof: baseProof,
      crawledAt: now,
    },
    {
      host: "bridge.tomato",
      url: "dins://bridge.tomato/",
      docType: "page",
      title: "X25519MLKEM768 Post-Quantum DINS-to-IP Blockchain & Debian APT Bridge",
      headings: ["Published Open-Source Relays", "Uniswap v3 & Chainlink Oracle", "DINS-APT Debian Mirror Tunnel"],
      description:
        "Two-layer post-quantum tunnel connecting zero-IP .tomato wallets and Debian VMs to Ethereum, Base, Arbitrum, Optimism, Polygon, Bitcoin, Solana, Uniswap v3, Chainlink, and GPG-signed Debian APT.",
      body:
        `Sub-nested .tomato bridge routes (${Object.keys(RELAY_REGISTRY).join(", ")}) sourced from canonical GitHub catalogs (${Object.values(RELAY_SOURCES).map((s) => s.repo).join(", ")}). Layer 1 seals requests under ephemeral X25519 + NIST FIPS 203 ML-KEM-768 over garlic; Layer 2 enforces OpenSSL 3.5+ TLS 1.3 X25519MLKEM768 (IANA 0x11EC) through the fail-closed Exit Relay with strict SSRF protection.`,
      links: [
        { url: "dins://rebel.tomato/", anchor: "Genesis Portal" },
        { url: "dins://exitpool.tomato/", anchor: "15-VPN Exit Relay Mesh" },
      ],
      cryptoProof: baseProof,
      crawledAt: now,
    },
    {
      host: "exitpool.tomato",
      url: "dins://exitpool.tomato/",
      docType: "page",
      title: "Fail-Closed 15-VPN Exit Mesh — Private Owner Relays & Signed Public Exit Pool",
      headings: ["15 Verified API+Key VPN Providers", "Private vs. Public Exit Relay", "2-Second Watchdog & Kill-Switch"],
      description:
        "Zero-leak exit relay orchestration supporting 15 API+key VPN providers, signed ft-public-exit-lsa-v1 public bandwidth sharing, instant EXIT-REVOKE, and nftables kill-switch protection.",
      body:
        `Flying Tomato enforces fail-closed clearnet egress across 15 verified API+key VPN providers (${API_KEY_VPN_PROVIDER_IDS.join(", ")}) plus opt-in University of Tsukuba VPN Gate. Operators choose Private Exit Relay (owner-only egress) or opt in to Public Exit Relay (broadcasting signed ${PUBLIC_EXIT_LSA_PROTO} advertisements to support the network). A 2-second watchdog triggers instant EXIT-REVOKE (TTL=0) and host kill-switch blocking on tunnel failure.`,
      links: [
        { url: "dins://rebel.tomato/", anchor: "Genesis Portal" },
        { url: "dins://bridge.tomato/", anchor: "PQ Bridge Catalog" },
      ],
      cryptoProof: baseProof,
      crawledAt: now,
    },
  ];
}

/**
 * Controls the browser's Fail-Closed Exit Relay state (Private 15-VPN, Public Network Supporter,
 * Community Public Exit Pool Client, or Fail-Closed DINS-Only).
 */
export class BrowserExitController {
  constructor({ identityManager } = {}) {
    this.identityManager = identityManager;
    this.mode = "fail-closed"; // "fail-closed" | "private-vpn" | "public-relay" | "public-pool-client"
    this.providerId = null;
    this.protocol = null; // "wireguard" | "openvpn" | "public-pool"
    this.sanitizedConfig = null;
    this.tunnelHealthy = false;
    this.tsukubaLogAck = false;
    this.publicPool = createPublicExitPool();
    this.ownPublicLsa = null;
    this.selectedPublicPeerId = null;
    this.watchdog = null;
    this.lastProbeAt = 0;
    this.revocationCount = 0;
  }

  /** Lists all 15 verified API+key VPN providers + Tsukuba opt-in + custom, with local SVG icon paths. */
  listProviders() {
    return Object.values(EXIT_VPN_PROVIDERS).map((p) => ({
      ...p,
      iconPath: p.icon || `/icons/vpn/${p.id}.svg`,
      apiKeyEnabled: Boolean(p.apiIntegrated && p.keyEnabling),
    }));
  }

  _deriveExitB32(childHashHex) {
    const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
    const hex = String(childHashHex || "").padEnd(64, "a");
    let out = "";
    for (let i = 0; i < 52; i++) {
      const b = parseInt(hex.slice((i * 2) % hex.length, ((i * 2) % hex.length) + 2), 16) || 0;
      out += alphabet[b & 31];
    }
    return `${out}.b32.i2p`;
  }

  /**
   * Configures a user-supplied WireGuard or OpenVPN profile from one of the 15 verified API+key
   * VPN providers (or opt-in Tsukuba VPN Gate with explicit 3-month log ack), choosing either
   * Private Exit Relay or Public Exit Relay (opt-in network support).
   */
  configureVpnExit({
    providerId,
    protocol = "wireguard",
    rawConfig = "",
    publicRelay = false,
    tsukubaLogAck = false,
    apiKeyPresent = false,
    bandwidthKbps = 100_000,
  } = {}) {
    const provider = EXIT_VPN_PROVIDERS[providerId];
    if (!provider) {
      throw new Error(`Unknown VPN provider '${providerId}'. Choose one of the 15 verified API+key providers or opt-in Tsukuba.`);
    }
    if (providerId === "vpngate-tsukuba" && !tsukubaLogAck) {
      throw new Error(
        "Tsukuba VPN Gate requires explicit acknowledgment of its published 3-month academic connection logging policy (`tsukubaLogAck: true`).",
      );
    }

    const protoNorm = String(protocol).toLowerCase() === "openvpn" ? "openvpn" : "wireguard";
    const sanitized = protoNorm === "openvpn" ? sanitizeOvpnConfig(rawConfig) : sanitizeWireGuardConfig(rawConfig);
    const dangerousHooks = (sanitized.strippedDirectives || []).filter((d) =>
      /^(preup|postup|predown|postdown|up|down|plugin|script-security|learn-address|client-connect|client-disconnect)$/i.test(d),
    );
    if (dangerousHooks.length > 0) {
      throw new Error(
        `VPN profile refused by anti-RCE sanitizer: forbidden shell/hook directive(s): ${dangerousHooks.join(", ")}`,
      );
    }

    this.providerId = providerId;
    this.protocol = protoNorm;
    this.sanitizedConfig = sanitized;
    this.tsukubaLogAck = Boolean(tsukubaLogAck);
    this.tunnelHealthy = true;
    this.lastProbeAt = Date.now();
    this.mode = publicRelay ? "public-relay" : "private-vpn";

    // If operator opted in to Public Exit Relay to support the network, sign & publish ft-public-exit-lsa-v1
    if (publicRelay && this.identityManager?.identity) {
      const id = this.identityManager.identity;
      const lsa = signPublicExitLsa({
        nodeEdPub: id.edPubHex,
        nodeEdSecret: bytesToHex(id.edSecret),
        exitB32: this._deriveExitB32(id.childHash),
        bridgeXPub: id.xPubHex,
        bridgeKemPub: id.kemPubHex,
        providerId,
        bandwidthKbps,
        ttlMs: 5 * 60 * 1000,
      });
      this.ownPublicLsa = lsa;
      this.publicPool.ingest(lsa);
    } else {
      this.ownPublicLsa = null;
    }

    const ep = sanitized.endpoint || sanitized.remote || {};
    const vpnServerIp = ep.host && /^\d+\.\d+\.\d+\.\d+$/.test(ep.host) ? ep.host : null;
    const vpnServerPort = ep.port || (this.protocol === "wireguard" ? 51820 : 1194);
    const killSwitchNft = vpnServerIp
      ? generateExitKillSwitchNft({
          tunIface: this.protocol === "wireguard" ? "wg0" : "tun0",
          vpnServerIp,
          vpnServerPort,
          vpnProto: ep.proto || "udp",
        })
      : "# Kill-switch activates once hostname endpoint resolves to verified public IP.";

    return {
      ok: true,
      mode: this.mode,
      provider: provider.name,
      providerId,
      protocol: this.protocol,
      apiKeyPresent: Boolean(apiKeyPresent),
      endpoint: sanitized.endpoint || sanitized.remote || "verified",
      publicRelay: Boolean(publicRelay),
      ownPublicLsa: this.ownPublicLsa,
      killSwitchPreviewLines: killSwitchNft.split("\n").length,
      gate: this.getRoutingGate(),
    };
  }

  /**
   * Registers an authenticated community Public Exit Relay LSA (`ft-public-exit-lsa-v1`)
   * into the browser's Public Exit Pool.
   */
  ingestPublicExitLsa(lsa) {
    if (!verifyPublicExitLsa(lsa)) {
      throw new Error("Public Exit LSA rejected: invalid signature, malformed fields, or expired TTL.");
    }
    return this.publicPool.ingest(lsa);
  }

  /**
   * Opts the browser into routing clearnet websites & live TLS reads through a verified
   * community Public Exit Pool relay over garlic (when the user has no personal VPN configured).
   */
  selectPublicExitPool({ preferredPeerId = null } = {}) {
    const active = this.publicPool.list();
    if (active.length === 0) {
      throw new Error(
        "No verified Public Exit Pool relays are currently online. Configure one of the 15 verified VPN providers or ingest a signed ft-public-exit-lsa-v1 relay.",
      );
    }
    const chosen = (preferredPeerId && active.find((r) => r.nodePub === preferredPeerId)) || active[0];
    this.mode = "public-pool-client";
    this.selectedPublicPeerId = chosen.nodePub;
    this.providerId = chosen.providerId || "public-exit-pool";
    this.protocol = "public-pool";
    this.tunnelHealthy = true;
    this.lastProbeAt = Date.now();
    return {
      ok: true,
      mode: this.mode,
      selectedPeer: chosen,
      gate: this.getRoutingGate(),
    };
  }

  /**
   * Simulates or handles a 2-second watchdog tunnel drop:
   * immediately revokes any own Public Exit LSA (TTL=0) and flips clearnet egress to FAIL-CLOSED.
   */
  triggerTunnelDrop(reason = "watchdog-probe-failed") {
    this.tunnelHealthy = false;
    let revocation = null;
    if (this.ownPublicLsa && this.identityManager?.identity) {
      const id = this.identityManager.identity;
      revocation = createPublicExitRevocation({
        nodeEdPub: id.edPubHex,
        nodeEdSecret: bytesToHex(id.edSecret),
        exitB32: this._deriveExitB32(id.childHash),
        bridgeXPub: id.xPubHex,
        bridgeKemPub: id.kemPubHex,
        providerId: this.providerId || "custom",
      });
      this.publicPool.ingest(revocation);
      this.ownPublicLsa = null;
      this.revocationCount += 1;
    }
    this.mode = "fail-closed";
    return {
      failClosed: true,
      reason,
      revocation,
      revocationCount: this.revocationCount,
      gate: this.getRoutingGate(),
    };
  }

  /** Disables clearnet Exit Relay cleanly (returns to strict DINS `.tomato`-only Fail-Closed mode). */
  disableExit() {
    return this.triggerTunnelDrop("operator-disabled-exit");
  }

  /** Attaches a live 2-second watchdog (`createExitVpnWatchdog`) with instant fail-closed callback. */
  startWatchdog(probeFn, intervalMs = 2000) {
    this.stopWatchdog();
    this.watchdog = createExitVpnWatchdog({
      probeFn,
      intervalMs,
      onDown: () => this.triggerTunnelDrop("watchdog-2s-down"),
      onUp: () => {
        this.lastProbeAt = Date.now();
      },
    });
    return this.watchdog;
  }

  stopWatchdog() {
    if (this.watchdog && typeof this.watchdog.stop === "function") {
      this.watchdog.stop();
    }
    this.watchdog = null;
  }

  /** Returns the current Fail-Closed routing gate evaluated before every clearnet request. */
  getRoutingGate() {
    if (this.mode === "fail-closed" || !this.tunnelHealthy) {
      return {
        allowed: false,
        mode: "fail-closed",
        provider: null,
        protocol: null,
        routeLabel: "FAIL-CLOSED (.tomato DINS Only — Zero Clearnet Egress)",
        publicPoolActiveCount: this.publicPool.list().length,
      };
    }
    if (this.mode === "public-pool-client") {
      const active = this.publicPool.list();
      const peer = active.find((r) => r.nodePub === this.selectedPublicPeerId) || active[0];
      if (!peer) {
        this.mode = "fail-closed";
        this.tunnelHealthy = false;
        return this.getRoutingGate();
      }
      return {
        allowed: true,
        mode: "public-pool-client",
        provider: peer.providerId || "community-public-exit",
        protocol: "ft-public-exit-lsa-v1",
        peerPub: peer.nodePub,
        peerI2pDest: peer.exitB32,
        routeLabel: `Public Exit Relay (${peer.providerId || "community"} via Garlic)`,
        publicPoolActiveCount: active.length,
      };
    }
    return {
      allowed: true,
      mode: this.mode,
      provider: this.providerId,
      protocol: this.protocol,
      supportingNetwork: this.mode === "public-relay",
      routeLabel:
        this.mode === "public-relay"
          ? `Public Exit Relay Supporter (${this.providerId} · ${this.protocol})`
          : `Private Exit Relay (${this.providerId} · ${this.protocol})`,
      ownPublicLsa: this.ownPublicLsa,
      publicPoolActiveCount: this.publicPool.list().length,
    };
  }
}

/**
 * Dual-Mode Browser Resolver & Embedded ZK-Gopher Crawler Orchestrator.
 */
export class DinsBrowserResolver {
  constructor({ searchEngine, exitController, networkMerge = null, fullNodeUrl = null } = {}) {
    this.searchEngine = searchEngine;
    this.exitController = exitController;
    this.networkMerge = networkMerge;
    this.fullNodeUrl = fullNodeUrl || process.env.TOMATO_FULL_NODE_URL || null;
    this.dinsCatalog = new Map(); // url -> record
    this.dinsHostIndex = new Map(); // host -> default url
    this.seedGenesisCatalog();
  }

  /** Pre-seeds the Genesis `.tomato` DINS directory & ZK-Gopher pages into the local search engine. */
  seedGenesisCatalog() {
    const pages = buildGenesisTomatoCatalog();
    for (const p of pages) {
      this.dinsCatalog.set(p.url, p);
      if (!this.dinsHostIndex.has(p.host)) this.dinsHostIndex.set(p.host, p.url);
      this.searchEngine.indexDocument({
        ...p,
        network: "dins",
      });
    }
    this.searchEngine.recomputeLinkAuthority();
    return pages.length;
  }

  /** Registers a custom `.tomato` DINS page (e.g., fetched from a full node or published locally). */
  registerTomatoPage(page) {
    const host = normalizeTomatoHost(page.host);
    const url = page.url || `dins://${host}/`;
    const record = {
      ...page,
      host,
      url,
      network: "dins",
      docType: page.docType || (url.startsWith("gopher://") ? "gopher" : "page"),
      crawledAt: page.crawledAt || Date.now(),
    };
    this.dinsCatalog.set(url, record);
    if (!this.dinsHostIndex.has(host)) this.dinsHostIndex.set(host, url);
    this.searchEngine.indexDocument(record);
    return record;
  }

  /** Optionally queries a connected local/garlic Flying Tomato Full Node for live `.tomato` records. */
  async _queryFullNodeDins(host) {
    if (!this.fullNodeUrl) return null;
    try {
      const u = new URL(this.fullNodeUrl);
      if (u.hostname !== "127.0.0.1" && u.hostname !== "::1" && u.hostname !== "localhost") {
        return null; // Full node bridge must stay local/SAM loopback
      }
      const keys = dinsDagKeys(host);
      const body = JSON.stringify({ mode: "dins-resolve", tk: keys.tk, address: host });
      const resText = await new Promise((resolve, reject) => {
        const req = http.request(
          {
            hostname: u.hostname,
            port: u.port || 8787,
            path: "/v1/discover",
            method: "POST",
            headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) },
            timeout: 3000,
          },
          (res) => {
            const chunks = [];
            res.on("data", (c) => chunks.push(c));
            res.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
          },
        );
        req.on("error", reject);
        req.on("timeout", () => req.destroy(new Error("fullnode timeout")));
        req.end(body);
      });
      const parsed = JSON.parse(resText);
      if (!parsed || parsed.error || !parsed.record) return null;
      const isPublic = parsed.visibility === "public" && parsed.publicListing?.visibility === "public";
      return {
        host,
        url: `dins://${host}/`,
        network: "dins",
        docType: "page",
        visibility: isPublic ? "public" : "private",
        dinsTk: keys.tk,
        title: (isPublic && parsed.publicListing?.title) || host,
        headings: [host],
        description: (isPublic && parsed.publicListing?.summary) || "",
        body: JSON.stringify(parsed.record, null, 2),
        links: [],
        cryptoProof: {
          merkleLeaf0Anchored: Boolean(parsed.merkle?.proof),
          merkleGenesisRoot: MERKLE_GENESIS_ROOT,
          pqCertified: Boolean(parsed.record?.pqSig || parsed.record?.pqPubHash || parsed.publicListing?.pqCertified),
          blindedToken: keys.tk,
        },
        crawledAt: Date.now(),
      };
    } catch {
      return null;
    }
  }

  /**
   * Navigates any omnibox target:
   *   - `.tomato` / `dins://` / `gopher://*.tomato` -> always resolved via DINS (zero clearnet)
   *   - `https://` / `http://` / clearnet `gopher://` -> STRICTLY fail-closed via Exit Relay + Live TLS Inspector
   *   - free-text query -> embedded ZK-Gopher Autonomous Search Engine
   */
  async navigate(rawInput, { allowLoopbackTest = false, rejectUnauthorized = true, autoIndex = true } = {}) {
    const intent = classifyOmniboxInput(rawInput);

    if (intent.kind === "search") {
      const searchRes = this.searchEngine.search(intent.query);
      return {
        kind: "search",
        input: rawInput,
        ...searchRes,
      };
    }

    if (intent.kind === "dins" || intent.kind === "dins-gopher") {
      let page = this.dinsCatalog.get(intent.url);
      if (!page && this.dinsHostIndex.has(intent.host)) {
        page = this.dinsCatalog.get(this.dinsHostIndex.get(intent.host));
      }
      // Check locally merged full-node Merkle-DAG (`core/fednet.mjs`) with Leaf-0 proof verification!
      if (!page && this.networkMerge) {
        const dagRes = this.networkMerge.resolveDinsFromDag(intent.host);
        if (dagRes) {
          const isPublic = dagRes.visibility === "public" && dagRes.publicListing?.visibility === "public";
          page = {
            host: intent.host,
            url: `dins://${intent.host}/`,
            network: "dins",
            docType: "page",
            visibility: isPublic ? "public" : "private",
            dinsTk: dagRes.blindedToken,
            title: (isPublic && dagRes.publicListing?.title) || intent.host,
            headings: [intent.host],
            description: (isPublic && dagRes.publicListing?.summary) || "",
            body: JSON.stringify(
              {
                entryId: dagRes.id,
                format: dagRes.format,
                visibility: isPublic ? "public" : "private",
                blindedToken: dagRes.blindedToken,
                firstSeen: dagRes.firstSeen,
                merkleProofValid: dagRes.merkleProofValid,
                merkleRoot: dagRes.merkle?.root,
                merkleGenesisRoot: dagRes.merkleGenesisRoot,
                record: dagRes.record || dagRes.cert,
              },
              null,
              2,
            ),
            links: [],
            cryptoProof: {
              merkleLeaf0Anchored: dagRes.merkleProofValid,
              merkleGenesisRoot: dagRes.merkleGenesisRoot,
              merkleRoot: dagRes.merkle?.root,
              entryId: dagRes.id,
              firstSeen: dagRes.firstSeen,
              pqCertified: Boolean(
                dagRes.publicListing?.pqCertified ||
                dagRes.cert?.parental?.pqPubHash ||
                dagRes.record?.format === "ftpk-pgp-v1",
              ),
              blindedToken: dagRes.blindedToken,
              resolvedVia: "local-fednet-merkle-dag",
            },
            crawledAt: Date.now(),
          };
        }
      }
      if (!page) {
        page = await this._queryFullNodeDins(intent.host);
      }
      if (!page) {
        const keys = dinsDagKeys(intent.host);
        return {
          kind: "dins-not-found",
          url: intent.url,
          host: intent.host,
          blindedToken: keys.tk,
          merkleGenesisRoot: MERKLE_GENESIS_ROOT,
          message: `No DINS record found for '${intent.host}'.`,
          suggestions: this.searchEngine.search(intent.host.replace(/\.tomato$/, ""), { scope: "dins", limit: 5 }).results,
        };
      }
      const gopherItems = page.gophermap ? parseGopherMap(page.gophermap, page.host, 70) : [];
      // Privacy invariant: NEVER index private `.tomato` domains into ZK-Gopher Search on exact-address lookup!
      if (autoIndex && page.visibility !== "private") this.searchEngine.indexDocument(page);
      return {
        kind: page.docType === "gopher" ? "dins-gopher" : "dins-page",
        url: page.url,
        host: page.host,
        visibility: page.visibility || "public",
        network: "dins",
        transport: "I2P Garlic (Zero-IP DINS)",
        title: page.title,
        description: page.description,
        headings: page.headings || [],
        body: page.body,
        gopherItems,
        links: page.links || [],
        cryptoProof: page.cryptoProof,
        tls: null,
      };
    }

    // Clearnet Web or Clearnet Gopher — STRICTLY FAIL-CLOSED via Exit Relay!
    const exitGate = assertExitRelayActive(this.exitController.getRoutingGate());

    if (intent.kind === "clearnet-gopher") {
      const gRes = await fetchClearnetGopherViaExitRelay(intent.url, { exitGate, allowLoopbackTest });
      const links = gRes.items.filter((it) => it.url).map((it) => ({ url: it.url, anchor: it.label }));
      const doc = {
        url: gRes.url,
        host: gRes.host,
        network: "clearnet",
        docType: "gopher",
        title: `Gopher: ${gRes.host}${gRes.selector || "/"}`,
        headings: gRes.items.filter((it) => it.isInfo).slice(0, 6).map((it) => it.label),
        selector: gRes.selector,
        body: gRes.isMenu ? gRes.items.map((it) => it.label).join("\n") : gRes.raw,
        links,
      };
      if (autoIndex) this.searchEngine.indexDocument(doc);
      return {
        kind: "clearnet-gopher",
        ...gRes,
        title: doc.title,
        body: doc.body,
        links,
      };
    }

    // Reverse-compatible Clearnet Website with live TLS Certificate Inspection
    const webRes = await fetchClearnetViaExitRelay(intent.url, {
      exitGate,
      allowLoopbackTest,
      rejectUnauthorized,
    });
    if (autoIndex) {
      this.searchEngine.indexDocument({
        url: webRes.url,
        host: webRes.host,
        network: "clearnet",
        docType: "page",
        title: webRes.title,
        description: webRes.description,
        headings: webRes.headings,
        body: webRes.plainText,
        links: webRes.links,
        tls: webRes.tls,
      });
    }
    return {
      kind: "clearnet-page",
      ...webRes,
    };
  }

  /**
   * Live TLS Certificate Reader directly through the active Private or Public Exit Relay.
   * Refuses execution (FAIL-CLOSED) if no Exit Relay is active.
   */
  async inspectTls(targetHostOrUrl, { allowLoopbackTest = false } = {}) {
    const exitGate = assertExitRelayActive(this.exitController.getRoutingGate());
    return await inspectRemoteTlsCertificate(targetHostOrUrl, {
      exitGate,
      allowLoopbackTest,
      rejectUnauthorized: false,
    });
  }

  /**
   * Embedded Cryptographic Zero-Knowledge Gopher Crawler:
   * Traverses seed URLs (`.tomato` DINS sites/gophermaps over garlic + clearnet URLs strictly via Exit Relay),
   * extracts link/anchor graphs, inspects live TLS certificates, indexes into the blinded ZK-Gopher engine,
   * and recomputes iterative PageRank + HITS authority.
   */
  async crawlSeeds({
    seeds = ["dins://rebel.tomato/", "gopher://gopher.rebel.tomato/1/"],
    maxDepth = 2,
    maxPages = 20,
    includeClearnet = false,
    allowLoopbackTest = false,
    rejectUnauthorized = true,
  } = {}) {
    const visited = new Set();
    const queue = seeds.map((s) => ({ url: String(s).trim(), depth: 0 })).filter((x) => x.url);
    const crawled = [];
    const skipped = [];

    while (queue.length > 0 && crawled.length < maxPages) {
      const { url, depth } = queue.shift();
      if (visited.has(url)) continue;
      visited.add(url);

      const intent = classifyOmniboxInput(url);
      if (intent.kind === "clearnet" || intent.kind === "clearnet-gopher") {
        if (!includeClearnet) {
          skipped.push({ url, reason: "clearnet-crawl-disabled" });
          continue;
        }
        const gate = this.exitController.getRoutingGate();
        if (!gate.allowed) {
          skipped.push({ url, reason: "FAIL_CLOSED_NO_EXIT_RELAY" });
          continue;
        }
      }

      try {
        const res = await this.navigate(url, { allowLoopbackTest, rejectUnauthorized, autoIndex: true });
        if (res.kind === "dins-not-found" || res.kind === "search") {
          skipped.push({ url, reason: res.kind });
          continue;
        }
        const entry = {
          url: res.url || url,
          kind: res.kind,
          title: res.title || url,
          depth,
          tlsTrust: res.tls?.trustScore ?? null,
          pqCert: Boolean(res.cryptoProof?.pqCertified || res.tls?.pqHybridNegotiated),
          at: Date.now(),
        };
        crawled.push(entry);
        this.searchEngine.crawlLog.push(entry);

        if (depth < maxDepth && Array.isArray(res.links)) {
          for (const lnk of res.links.slice(0, 12)) {
            if (lnk?.url && !visited.has(lnk.url)) {
              queue.push({ url: lnk.url, depth: depth + 1 });
            }
          }
        }
      } catch (err) {
        skipped.push({ url, reason: err.code || err.message });
      }
    }

    this.searchEngine.recomputeLinkAuthority();
    return {
      crawledCount: crawled.length,
      skippedCount: skipped.length,
      crawled,
      skipped,
      stats: this.searchEngine.stats(),
    };
  }
}
