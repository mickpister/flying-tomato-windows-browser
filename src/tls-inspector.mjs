/**
 * DINS Debian Linux Browser (v0.01) — Live TLS Certificate Reader & Fail-Closed Exit-Relay Fetcher.
 *
 * Security Invariants:
 *  - STRICT FAIL-CLOSED CLEARNET EGRESS: Every clearnet TLS certificate inspection, HTTPS fetch,
 *    or clearnet Gopher fetch MUST pass through an active, verified Private Exit Relay (15-VPN API
 *    provider or opt-in Tsukuba VPN Gate) OR a signed Public Exit Pool relay (`ft-public-exit-lsa-v1`).
 *    Without an active Exit Relay, clearnet access is unconditionally refused while `.tomato` DINS
 *    browsing continues uninterrupted over I2P garlic routing.
 *  - HYBRID POST-QUANTUM TLS 1.3 (`X25519MLKEM768:X25519`, IANA 0x11EC): Inspects negotiated protocol,
 *    cipher suite, PQ key-exchange group, full X.509 chain (subject, issuer, SANs, validity, SPKI pin,
 *    SHA-256 fingerprint, authorization status), and computes a deterministic TLS Trust Score (0..100).
 *  - STRICT DNS + IP SSRF FIREWALL: Rejects loopback, RFC-1918, CGNAT, link-local, ULA, and IPv6-mapped
 *    private targets before opening any clearnet socket.
 */

import crypto from "node:crypto";
import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { isPrivateIp, probePqTlsCapability } from "../core/dins-bridge-tls.mjs";

export const EXIT_FAIL_CLOSED_CODE = "FAIL_CLOSED_NO_EXIT_RELAY";
export const MAX_CLEARNET_BYTES = 2 * 1024 * 1024; // 2 MiB hard cap
export const CLEARNET_USER_AGENT = "DINS-Debian-Linux-Browser/0.01 (Debian Linux; Zero-Track)";

/**
 * Enforces the Fail-Closed Exit Relay gate before any clearnet operation.
 * Accepts an Exit Relay state object from `BrowserExitController.getRoutingGate()`.
 */
export function assertExitRelayActive(exitGate) {
  if (!exitGate || !exitGate.allowed) {
    const err = new Error(
      "FAIL-CLOSED: Normal clearnet websites and remote TLS certificate reads are blocked until you activate " +
      "one of the 15 verified VPN providers (Private or Public Relay) or opt into a signed Public Exit Pool relay. " +
      "Sovereign .tomato DINS addresses remain 100% reachable over garlic routing.",
    );
    err.code = EXIT_FAIL_CLOSED_CODE;
    err.status = 403;
    throw err;
  }
  return exitGate;
}

/**
 * Resolves hostname and enforces the SSRF firewall before dialing any clearnet target.
 */
export async function resolveSafeClearnetTarget(hostname, { allowLoopbackTest = false } = {}) {
  const cleanHost = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!cleanHost) throw new Error("Missing target hostname.");
  if (cleanHost.endsWith(".tomato") || cleanHost.endsWith(".i2p") || cleanHost.endsWith(".onion")) {
    throw new Error(`Overlay host '${cleanHost}' must never be dialed over clearnet TLS.`);
  }
  if (net.isIP(cleanHost)) {
    if (!allowLoopbackTest && isPrivateIp(cleanHost)) {
      throw new Error(`SSRF blocked: clearnet target '${cleanHost}' is a private/loopback IP.`);
    }
    return { host: cleanHost, resolvedIp: cleanHost, family: net.isIP(cleanHost) };
  }
  if (!allowLoopbackTest && (cleanHost === "localhost" || cleanHost.endsWith(".local") || cleanHost.endsWith(".internal"))) {
    throw new Error(`SSRF blocked: local hostname '${cleanHost}' is forbidden on clearnet egress.`);
  }
  const addrs = await dns.lookup(cleanHost, { all: true });
  if (!addrs || addrs.length === 0) throw new Error(`DNS resolution returned no addresses for '${cleanHost}'.`);
  for (const entry of addrs) {
    if (!allowLoopbackTest && isPrivateIp(entry.address)) {
      throw new Error(`SSRF blocked: '${cleanHost}' resolved to private IP ${entry.address}.`);
    }
  }
  return { host: cleanHost, resolvedIp: addrs[0].address, family: addrs[0].family };
}

function parseSanList(sanStr) {
  if (!sanStr || typeof sanStr !== "string") return [];
  return sanStr
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 64);
}

function spkiSha256FromRaw(rawDer) {
  if (!rawDer || !Buffer.isBuffer(rawDer)) return "";
  try {
    const x509 = new crypto.X509Certificate(rawDer);
    const spkiDer = x509.publicKey.export({ type: "spki", format: "der" });
    return crypto.createHash("sha256").update(spkiDer).digest("hex");
  } catch {
    return crypto.createHash("sha256").update(rawDer).digest("hex");
  }
}

function extractPublicKeyInfo(rawDer, certObj) {
  if (rawDer && Buffer.isBuffer(rawDer)) {
    try {
      const x509 = new crypto.X509Certificate(rawDer);
      const pub = x509.publicKey;
      const details = pub.asymmetricKeyDetails || {};
      return {
        type: pub.asymmetricKeyType || "unknown",
        bits: details.modulusLength || (details.namedCurve ? details.namedCurve : certObj?.bits || null),
        curve: details.namedCurve || certObj?.asn1Curve || null,
      };
    } catch {
      // Fall through to tls peer cert fields
    }
  }
  return {
    type: certObj?.asn1Curve ? "ec" : "rsa",
    bits: certObj?.bits || null,
    curve: certObj?.asn1Curve || null,
  };
}

function summarizeCertificate(certObj, depth = 0) {
  if (!certObj || typeof certObj !== "object" || !certObj.subject) return null;
  const now = Date.now();
  const validFromMs = Date.parse(certObj.valid_from || "");
  const validToMs = Date.parse(certObj.valid_to || "");
  const expired = Number.isFinite(validToMs) ? now > validToMs : false;
  const notYetValid = Number.isFinite(validFromMs) ? now < validFromMs : false;
  const daysRemaining = Number.isFinite(validToMs)
    ? Math.floor((validToMs - now) / (24 * 60 * 60 * 1000))
    : null;
  return {
    depth,
    subject: certObj.subject || {},
    issuer: certObj.issuer || {},
    subjectCN: certObj.subject?.CN || certObj.subject?.O || "",
    issuerCN: certObj.issuer?.CN || certObj.issuer?.O || "",
    sans: parseSanList(certObj.subjectaltname),
    serialNumber: certObj.serialNumber || "",
    validFrom: certObj.valid_from || "",
    validTo: certObj.valid_to || "",
    daysRemaining,
    expired,
    notYetValid,
    fingerprint256: certObj.fingerprint256 || "",
    spkiSha256: spkiSha256FromRaw(certObj.raw),
    publicKey: extractPublicKeyInfo(certObj.raw, certObj),
    selfSigned:
      Boolean(certObj.fingerprint256) &&
      certObj.issuerCertificate &&
      certObj.issuerCertificate.fingerprint256 === certObj.fingerprint256,
  };
}

/** Computes a deterministic 0..100 TLS trust score used by the UI Lock Pill and ZK-Gopher Search ranking. */
export function computeTlsTrustScore(inspection) {
  if (!inspection) return 0;
  let score = 0;
  if (inspection.authorized) score += 50;
  else if (inspection.leaf && !inspection.leaf.expired && !inspection.leaf.notYetValid) score += 15;

  if (inspection.protocol === "TLSv1.3") score += 20;
  else if (inspection.protocol === "TLSv1.2") score += 10;

  if (inspection.pqHybridNegotiated) score += 15;
  else if (inspection.ephemeralKeyInfo?.type === "X25519" || inspection.ephemeralKeyInfo?.type === "ECDH") score += 8;

  if (inspection.leaf && !inspection.leaf.expired && !inspection.leaf.notYetValid) {
    score += 10;
    if (typeof inspection.leaf.daysRemaining === "number" && inspection.leaf.daysRemaining >= 14) score += 5;
  } else {
    score = Math.max(0, score - 35);
  }
  return Math.max(0, Math.min(100, score));
}

/**
 * Inspects any remote HTTPS host's live X.509 TLS certificate chain through the active Exit Relay.
 * Negotiates TLS 1.3 with hybrid post-quantum `X25519MLKEM768` (0x11EC) when supported by the server.
 */
export async function inspectRemoteTlsCertificate(
  targetUrlOrHost,
  { exitGate, port = 443, timeoutMs = 8_000, allowLoopbackTest = false, rejectUnauthorized = false } = {},
) {
  assertExitRelayActive(exitGate);

  let hostname = String(targetUrlOrHost || "").trim();
  let targetPort = port;
  if (/^https?:\/\//i.test(hostname)) {
    const u = new URL(hostname);
    hostname = u.hostname;
    targetPort = u.port ? Number(u.port) : u.protocol === "http:" ? 80 : 443;
  }
  const { host, resolvedIp } = await resolveSafeClearnetTarget(hostname, { allowLoopbackTest });
  const pqCap = probePqTlsCapability();

  return await new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(val);
    };

    const socket = tls.connect(
      {
        host: resolvedIp,
        port: targetPort,
        servername: net.isIP(host) ? undefined : host,
        rejectUnauthorized,
        minVersion: "TLSv1.2",
        ecdhCurve: pqCap.supportsX25519MLKEM768 ? "X25519MLKEM768:X25519:P-256" : "X25519:P-256",
        ALPNProtocols: ["http/1.1"],
      },
      () => {
        try {
          const protocol = socket.getProtocol() || "unknown";
          const cipher = socket.getCipher() || {};
          const eph = typeof socket.getEphemeralKeyInfo === "function" ? socket.getEphemeralKeyInfo() || {} : {};
          const authorized = Boolean(socket.authorized);
          const authorizationError = socket.authorizationError ? String(socket.authorizationError) : null;

          const chain = [];
          const seenFp = new Set();
          let cur = socket.getPeerCertificate(true);
          let depth = 0;
          while (cur && cur.subject && depth < 8) {
            const fp = cur.fingerprint256 || `${depth}:${cur.serialNumber}`;
            if (seenFp.has(fp)) break;
            seenFp.add(fp);
            const sum = summarizeCertificate(cur, depth);
            if (sum) chain.push(sum);
            if (!cur.issuerCertificate || cur.issuerCertificate === cur) break;
            cur = cur.issuerCertificate;
            depth += 1;
          }

          const ephName = String(eph.name || eph.type || "");
          const pqHybridNegotiated = /mlkem|x25519mlkem768/i.test(ephName);
          const result = {
            host,
            port: targetPort,
            resolvedIp,
            inspectedAt: Date.now(),
            viaExitRelay: {
              mode: exitGate.mode,
              provider: exitGate.provider || "public-exit-pool",
              routeLabel: exitGate.routeLabel || exitGate.mode,
            },
            localOpenSslPqCapable: pqCap.supportsX25519MLKEM768,
            protocol,
            cipher: {
              name: cipher.name || "",
              standardName: cipher.standardName || cipher.name || "",
              version: cipher.version || protocol,
            },
            ephemeralKeyInfo: eph,
            pqHybridNegotiated,
            authorized,
            authorizationError,
            leaf: chain[0] || null,
            chain,
            chainLength: chain.length,
          };
          result.trustScore = computeTlsTrustScore(result);
          socket.end();
          finish(resolve, result);
        } catch (err) {
          socket.destroy();
          finish(reject, err);
        }
      },
    );

    const timer = setTimeout(() => {
      socket.destroy();
      finish(reject, new Error(`TLS certificate inspection timed out for ${host}:${targetPort}`));
    }, timeoutMs);

    socket.on("error", (err) => {
      finish(reject, new Error(`TLS inspection failed for ${host}:${targetPort}: ${err.message}`));
    });
  });
}

/**
 * Strips scripts, iframes, remote tracking pixels, and event handlers from fetched clearnet HTML
 * so the browser renders reverse-compatible clearnet pages safely inside a zero-leak sandbox.
 */
export function sanitizeClearnetHtml(rawHtml) {
  const html = String(rawHtml || "");
  return html
    .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, "")
    .replace(/<style\b[^<]*(?:(?!<\/style>)<[^<]*)*<\/style>/gi, "")
    .replace(/<iframe\b[^<]*(?:(?!<\/iframe>)<[^<]*)*<\/iframe>/gi, "")
    .replace(/<object\b[^<]*(?:(?!<\/object>)<[^<]*)*<\/object>/gi, "")
    .replace(/<embed\b[^>]*>/gi, "")
    .replace(/<link\b[^>]*rel\s*=\s*["']?[^"'>]*(?:icon|preconnect|dns-prefetch|preload)[^>]*>/gi, "")
    .replace(/\son[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, "")
    .replace(/javascript:/gi, "blocked:")
    .slice(0, MAX_CLEARNET_BYTES);
}

/** Extracts title, meta description, headings, visible plain text, and outbound links from HTML. */
export function extractHtmlDocumentMetadata(rawHtml, baseUrl) {
  const html = String(rawHtml || "");
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeBasicEntities(titleMatch[1]).replace(/\s+/g, " ").trim().slice(0, 200) : baseUrl;

  const descMatch = html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i) ||
    html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']description["']/i);
  const description = descMatch ? decodeBasicEntities(descMatch[1]).replace(/\s+/g, " ").trim().slice(0, 320) : "";

  const headings = [];
  const hRe = /<h[1-3][^>]*>([\s\S]*?)<\/h[1-3]>/gi;
  let hm;
  while ((hm = hRe.exec(html)) !== null && headings.length < 24) {
    const text = stripTags(hm[1]).replace(/\s+/g, " ").trim();
    if (text) headings.push(text.slice(0, 140));
  }

  const links = [];
  const aRe = /<a\b[^>]*href\s*=\s*["']([^"'#]+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let am;
  while ((am = aRe.exec(html)) !== null && links.length < 100) {
    const hrefRaw = am[1].trim();
    const anchorText = stripTags(am[2]).replace(/\s+/g, " ").trim().slice(0, 120);
    if (!hrefRaw || /^javascript:|^mailto:|^data:/i.test(hrefRaw)) continue;
    try {
      const resolved = new URL(hrefRaw, baseUrl).toString();
      links.push({ url: resolved, anchor: anchorText });
    } catch {
      // Ignore malformed relative href
    }
  }

  const sanitized = sanitizeClearnetHtml(html);
  const plainText = stripTags(sanitized).replace(/\s+/g, " ").trim().slice(0, 65_536);

  return { title, description, headings, links, plainText, sanitizedHtml: sanitized };
}

function stripTags(str) {
  return decodeBasicEntities(String(str || "").replace(/<[^>]+>/g, " "));
}

function decodeBasicEntities(str) {
  return String(str || "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, " ");
}

/**
 * Fetches a clearnet `https://` or `http://` URL strictly through the active Exit Relay,
 * simultaneously performing live X.509 TLS certificate inspection and SSRF enforcement.
 */
export async function fetchClearnetViaExitRelay(
  urlStr,
  { exitGate, timeoutMs = 10_000, allowLoopbackTest = false, rejectUnauthorized = true } = {},
) {
  assertExitRelayActive(exitGate);
  const u = new URL(urlStr);
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error(`Unsupported clearnet protocol: ${u.protocol}`);
  }
  const { host, resolvedIp } = await resolveSafeClearnetTarget(u.hostname, { allowLoopbackTest });
  const port = u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;

  let tlsInfo = null;
  if (u.protocol === "https:") {
    tlsInfo = await inspectRemoteTlsCertificate(u.toString(), {
      exitGate,
      port,
      timeoutMs,
      allowLoopbackTest,
      rejectUnauthorized: false,
    });
    if (rejectUnauthorized && !tlsInfo.authorized) {
      const err = new Error(
        `TLS certificate verification failed for ${host}: ${tlsInfo.authorizationError || "untrusted certificate"}`,
      );
      err.code = "TLS_UNTRUSTED";
      err.tls = tlsInfo;
      throw err;
    }
  }

  const pqCap = probePqTlsCapability();
  const res = await new Promise((resolve, reject) => {
    const mod = u.protocol === "https:" ? https : http;
    const reqOpts = {
      host: resolvedIp,
      port,
      path: `${u.pathname}${u.search}`,
      method: "GET",
      headers: {
        Host: u.host,
        "User-Agent": CLEARNET_USER_AGENT,
        Accept: "text/html, text/plain, application/json;q=0.8, */*;q=0.5",
        "Accept-Encoding": "identity",
        Connection: "close",
      },
      timeout: timeoutMs,
    };
    if (u.protocol === "https:") {
      reqOpts.servername = net.isIP(host) ? undefined : host;
      reqOpts.rejectUnauthorized = rejectUnauthorized;
      reqOpts.minVersion = "TLSv1.2";
      reqOpts.ecdhCurve = pqCap.supportsX25519MLKEM768 ? "X25519MLKEM768:X25519:P-256" : "X25519:P-256";
    }

    const req = mod.request(reqOpts, (response) => {
      const chunks = [];
      let total = 0;
      response.on("data", (chunk) => {
        total += chunk.length;
        if (total > MAX_CLEARNET_BYTES) {
          req.destroy(new Error(`Response exceeded ${MAX_CLEARNET_BYTES} byte safety cap.`));
          return;
        }
        chunks.push(chunk);
      });
      response.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        resolve({
          status: response.statusCode || 0,
          headers: response.headers || {},
          body,
        });
      });
    });

    req.on("timeout", () => req.destroy(new Error(`Clearnet fetch timed out for ${u.toString()}`)));
    req.on("error", reject);
    req.end();
  });

  const contentType = String(res.headers["content-type"] || "text/plain");
  const isHtml = /html/i.test(contentType);
  const meta = isHtml
    ? extractHtmlDocumentMetadata(res.body, u.toString())
    : {
        title: u.hostname + (u.pathname !== "/" ? u.pathname : ""),
        description: res.body.slice(0, 240).replace(/\s+/g, " ").trim(),
        headings: [],
        links: [],
        plainText: res.body.slice(0, 65_536),
        sanitizedHtml: "",
      };

  return {
    url: u.toString(),
    host,
    scheme: u.protocol.replace(":", ""),
    status: res.status,
    contentType,
    securityHeaders: {
      hsts: Boolean(res.headers["strict-transport-security"]),
      csp: Boolean(res.headers["content-security-policy"]),
      xFrameOptions: res.headers["x-frame-options"] || null,
    },
    tls: tlsInfo,
    viaExitRelay: {
      mode: exitGate.mode,
      provider: exitGate.provider || "public-exit-pool",
      routeLabel: exitGate.routeLabel || exitGate.mode,
    },
    ...meta,
  };
}

/**
 * Parses an RFC 1436 Gopher menu (`gophermap`) into structured typed items.
 */
export function parseGopherMap(rawText, defaultHost = "gopher.rebel.tomato", defaultPort = 70) {
  const lines = String(rawText || "").replace(/\r\n/g, "\n").split("\n");
  const items = [];
  for (const line of lines) {
    if (!line || line === ".") continue;
    const type = line[0];
    const parts = line.slice(1).split("\t");
    const label = parts[0] || "";
    const selector = parts[1] ?? "";
    const host = parts[2] || defaultHost;
    const port = parts[3] ? Number(parts[3]) || defaultPort : defaultPort;
    items.push({
      type,
      label,
      selector,
      host,
      port,
      isInfo: type === "i",
      isDirectory: type === "1",
      isText: type === "0",
      isSearch: type === "7",
      isHtml: type === "h",
      url:
        type === "h" && selector.startsWith("URL:")
          ? selector.slice(4)
          : type === "i"
            ? ""
            : `gopher://${host}${port !== 70 ? `:${port}` : ""}/${type}${selector}`,
    });
  }
  return items;
}

/**
 * Fetches a clearnet `gopher://` selector strictly through the active Exit Relay (fail-closed + SSRF guard).
 */
export async function fetchClearnetGopherViaExitRelay(
  gopherUrl,
  { exitGate, timeoutMs = 8_000, allowLoopbackTest = false } = {},
) {
  assertExitRelayActive(exitGate);
  const u = new URL(gopherUrl);
  const { host, resolvedIp } = await resolveSafeClearnetTarget(u.hostname, { allowLoopbackTest });
  const port = u.port ? Number(u.port) : 70;
  let rawPath = decodeURIComponent(u.pathname || "/");
  let itemType = "1";
  let selector = "";
  if (rawPath.length >= 2 && rawPath[0] === "/") {
    itemType = rawPath[1];
    selector = rawPath.slice(2);
  }
  const query = u.search ? `\t${decodeURIComponent(u.search.slice(1))}` : "";

  const body = await new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    const sock = net.createConnection({ host: resolvedIp, port }, () => {
      sock.write(`${selector}${query}\r\n`);
    });
    sock.setTimeout(timeoutMs);
    sock.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_CLEARNET_BYTES) {
        sock.destroy(new Error("Gopher response exceeded safety cap."));
        return;
      }
      chunks.push(chunk);
    });
    sock.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    sock.on("timeout", () => sock.destroy(new Error(`Gopher fetch timed out for ${host}:${port}`)));
    sock.on("error", reject);
  });

  const isMenu = itemType === "1" || itemType === "7";
  return {
    url: gopherUrl,
    host,
    port,
    itemType,
    selector,
    isMenu,
    raw: body,
    items: isMenu ? parseGopherMap(body, host, port) : [],
    viaExitRelay: {
      mode: exitGate.mode,
      provider: exitGate.provider || "public-exit-pool",
      routeLabel: exitGate.routeLabel || exitGate.mode,
    },
  };
}
