import { encryptedRpcCall } from "./ipc-crypto.js";

const state = {
  sessionToken: "",
  serverXPubHex: "",
  seq: 0,
  activeScope: "all",
  selectedProvider: "mullvad",
  lastTls: null,
  lastDinsCert: null,
  entropyPool: null,
  entropyPtr: 0,
  entropyCount: 0,
  entropyLimit: 220,
  entropyLastMs: 0,
  entropyHeld: false,
};

function $(id) {
  return document.getElementById(id);
}

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showAlert(msg, kind = "info") {
  const el = $("global-alert");
  if (!msg) {
    el.innerHTML = "";
    return;
  }
  el.innerHTML = `<div class="alert ${kind}">${escapeHtml(msg)}</div>`;
}

async function rpc(action, params = {}) {
  state.seq += 1;
  const res = await encryptedRpcCall({
    sessionToken: state.sessionToken,
    serverXPubHex: state.serverXPubHex,
    seq: state.seq,
    action,
    params,
  });
  if (res && res.ok === false) {
    const err = new Error(res.error || "Encrypted IPC call failed.");
    err.code = res.code;
    err.tls = res.tls;
    throw err;
  }
  return res;
}

function switchTab(tabName) {
  document.querySelectorAll(".nav-tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabName);
  });
  document.querySelectorAll(".view-section").forEach((sec) => {
    sec.classList.toggle("active", sec.id === `tab-${tabName}`);
  });
}

function updateTopPills(statusRes) {
  const id = statusRes.identity;
  const gate = statusRes.exitGate;

  const modePill = $("pill-mode");
  if (id.persistent) {
    modePill.textContent = `PERSISTENT (${id.handle})`;
    modePill.className = "pill green";
  } else {
    modePill.textContent = "DESTRUCTIVE (RAM)";
    modePill.className = "pill amber";
  }

  const exitPill = $("pill-exit");
  if (gate.allowed) {
    exitPill.textContent = gate.routeLabel;
    exitPill.className = "pill green";
  } else {
    exitPill.textContent = "FAIL-CLOSED (.tomato ONLY)";
    exitPill.className = "pill red";
  }

  const gateSummary = $("exit-gate-summary");
  gateSummary.className = gate.allowed ? "alert success" : "alert error";
  gateSummary.textContent = `Exit Gate: ${gate.routeLabel} | Public Exit Pool Online: ${gate.publicPoolActiveCount}`;

  $("identity-summary").textContent = JSON.stringify(id, null, 2);
  $("crawler-stats").textContent = JSON.stringify(statusRes.searchStats, null, 2);
}

async function refreshStatus() {
  const st = await rpc("status");
  updateTopPills(st);
  const certs = await rpc("identity.certificates");
  if (certs.certificates) {
    $("certs-box").textContent = JSON.stringify(
      {
        summary: certs.certificates.summary,
        pqCert: certs.certificates.pqCert,
        merkleGenesisRoot: certs.certificates.merkleGenesisRoot,
        ftpkArmorPreview: certs.certificates.ftpkArmor?.slice(0, 420) + "…",
      },
      null,
      2,
    );
  } else {
    $("certs-box").textContent =
      "Running in Destructive (RAM-only) Mode. Commit Persistent Mode above to generate Genesis/Epoch chain, FIPS 205 SLH-DSA-SHA2-128f browser cert, and opaque ftpk-pgp-v1 armored key block.";
  }
  return st;
}

async function loadProviders() {
  const res = await rpc("exit.providers");
  const grid = $("vpn-provider-grid");
  grid.innerHTML = "";
  for (const p of res.providers) {
    const card = document.createElement("div");
    card.className = `provider-card${p.id === state.selectedProvider ? " selected" : ""}`;
    card.dataset.provider = p.id;
    card.innerHTML = `
      <img class="provider-icon" src="${escapeHtml(p.iconPath)}" alt="${escapeHtml(p.name)}">
      <div>
        <div style="font-weight:700;font-size:13px;">${escapeHtml(p.name)}</div>
        <div class="muted" style="font-size:11px;">${escapeHtml(p.protocols?.join(" / ") || "WG / OVPN")} · ${p.apiKeyEnabled ? "API+Key" : "Opt-In"}</div>
      </div>
    `;
    card.addEventListener("click", () => {
      state.selectedProvider = p.id;
      grid.querySelectorAll(".provider-card").forEach((el) => {
        el.classList.toggle("selected", el.dataset.provider === p.id);
      });
    });
    grid.appendChild(card);
  }
}

function renderSearchResults(res) {
  const out = $("browse-output");
  if (!res.results || res.results.length === 0) {
    out.innerHTML = `<div class="card"><h3>No ZK-Gopher matches for "${escapeHtml(res.query?.raw || "")}"</h3><p class="muted">Try another query, switch scope, or run the ZK-Gopher Crawler.</p></div>`;
    return;
  }
  let html = `<div class="muted" style="margin-bottom:10px;">Showing ${res.results.length} of ${res.totalMatches} matches (${res.dedupedCount} SimHash near-duplicates collapsed) · Blinded Query Tokens: <code>${escapeHtml((res.blindedQueryTokens || []).map((t) => t.slice(0, 12) + "…").join(", "))}</code></div>`;
  for (const r of res.results) {
    const badges = (r.badges || [])
      .map((b) => {
        const cls = /FIPS|Leaf-0|MLKEM/i.test(b) ? "pq" : /DINS/i.test(b) ? "dins" : "tls";
        return `<span class="badge ${cls}">${escapeHtml(b)}</span>`;
      })
      .join("");
    html += `
      <article class="result-card">
        <div class="result-url">${escapeHtml(r.url)}</div>
        <button class="result-title" data-open-url="${escapeHtml(r.url)}">${escapeHtml(r.title)}</button>
        <p class="muted" style="margin:4px 0;">${escapeHtml(r.snippet)}</p>
        <div class="badge-row">${badges}</div>
        <div class="score-bar">Score ${r.scores.final} · BM25F ${r.scores.bm25f} · PageRank ${r.scores.pageRank} · HITS ${r.scores.hitsAuth} · Semantic ${r.scores.semanticCosine} · CryptoTrust ${r.scores.cryptoTrust}</div>
      </article>
    `;
  }
  out.innerHTML = html;
  out.querySelectorAll("[data-open-url]").forEach((btn) => {
    btn.addEventListener("click", () => navigateTo(btn.dataset.openUrl));
  });
}

function renderPageResult(res) {
  const out = $("browse-output");
  const lockPill = $("pill-lock");

  if (res.kind === "dins-page" || res.kind === "dins-gopher") {
    state.lastDinsCert = res.cryptoProof || null;
    state.lastTls = null;
    lockPill.textContent = res.cryptoProof?.pqCertified ? "Lock: DINS FIPS 205 PQ" : "Lock: DINS Garlic";
    lockPill.className = "pill green";
  } else if (res.kind === "clearnet-page") {
    state.lastTls = res.tls || null;
    state.lastDinsCert = null;
    if (res.tls?.pqHybridNegotiated) {
      lockPill.textContent = `Lock: TLS 1.3 X25519MLKEM768 (${res.tls.trustScore})`;
      lockPill.className = "pill green";
    } else if (res.tls?.authorized) {
      lockPill.textContent = `Lock: ${res.tls.protocol} Verified (${res.tls.trustScore})`;
      lockPill.className = "pill blue";
    } else {
      lockPill.textContent = "Lock: Clearnet Unverified";
      lockPill.className = "pill amber";
    }
    if (res.tls) renderTlsReport(res.tls);
  }

  let bodyHtml = "";
  if (res.kind === "dins-not-found") {
    bodyHtml = `
      <div class="card">
        <h2>${escapeHtml(res.host)} — Not Found on Local DINS Cache</h2>
        <p class="muted">${escapeHtml(res.message)}</p>
        <p class="mono">Blinded scrypt Token: ${escapeHtml(res.blindedToken)}</p>
      </div>
    `;
  } else if (res.gopherItems && res.gopherItems.length > 0) {
    const rows = res.gopherItems
      .map((it) => {
        if (it.isInfo) return `<li><span class="gopher-type">INFO</span><span>${escapeHtml(it.label)}</span></li>`;
        const tag = it.isDirectory ? "DIR" : it.isText ? "TXT" : it.isHtml ? "URL" : it.type.toUpperCase();
        return `<li><span class="gopher-type">${escapeHtml(tag)}</span><button class="gopher-link" data-open-url="${escapeHtml(it.url)}">${escapeHtml(it.label)}</button></li>`;
      })
      .join("");
    bodyHtml = `
      <div class="card">
        <div class="result-url">${escapeHtml(res.url)} · ${escapeHtml(res.transport || res.viaExitRelay?.routeLabel || "")}</div>
        <h2>${escapeHtml(res.title)}</h2>
        <ul class="gopher-menu">${rows}</ul>
      </div>
    `;
  } else {
    const linksHtml = (res.links || [])
      .slice(0, 12)
      .map((l) => `<button class="chip" data-open-url="${escapeHtml(l.url)}">${escapeHtml(l.anchor || l.url)}</button>`)
      .join("");
    bodyHtml = `
      <div class="card">
        <div class="result-url">${escapeHtml(res.url)} · ${escapeHtml(res.transport || res.viaExitRelay?.routeLabel || "")}</div>
        <h2>${escapeHtml(res.title)}</h2>
        <p class="muted">${escapeHtml(res.description || "")}</p>
        <div class="pre-box">${escapeHtml(res.body || res.plainText || "")}</div>
        ${linksHtml ? `<h3 style="margin-top:12px;">Outbound Links</h3><div class="quick-links">${linksHtml}</div>` : ""}
      </div>
    `;
  }

  out.innerHTML = bodyHtml;
  out.querySelectorAll("[data-open-url]").forEach((btn) => {
    btn.addEventListener("click", () => navigateTo(btn.dataset.openUrl));
  });
}

function renderTlsReport(tls) {
  const out = $("tls-output");
  if (!tls) return;
  const pqBadge = tls.pqHybridNegotiated
    ? `<span class="badge pq">TLS 1.3 Hybrid PQ X25519MLKEM768 (0x11EC)</span>`
    : `<span class="badge tls">${escapeHtml(tls.protocol)} (${escapeHtml(tls.ephemeralKeyInfo?.name || tls.ephemeralKeyInfo?.type || "classical")})</span>`;
  const authBadge = tls.authorized
    ? `<span class="badge pq">Chain Verified (Authorized)</span>`
    : `<span class="badge dins">Unverified: ${escapeHtml(tls.authorizationError || "self-signed")}</span>`;
  out.innerHTML = `
    <h3>Live TLS Certificate Report: ${escapeHtml(tls.host)}:${tls.port}</h3>
    <div class="badge-row" style="margin-bottom:10px;">
      ${pqBadge}
      ${authBadge}
      <span class="badge">Trust Score: ${tls.trustScore}/100</span>
      <span class="badge">Via: ${escapeHtml(tls.viaExitRelay?.routeLabel || "")}</span>
    </div>
    <pre class="pre-box">${escapeHtml(JSON.stringify(tls, null, 2))}</pre>
  `;
}

async function navigateTo(input) {
  showAlert("");
  $("omnibox-input").value = input;
  switchTab("browse");
  try {
    const res = await rpc("browse.navigate", { input });
    if (res.kind === "search") {
      renderSearchResults(res);
    } else {
      renderPageResult(res);
    }
    if (res.exitGate) {
      const st = await rpc("status");
      updateTopPills(st);
    }
  } catch (err) {
    showAlert(err.message, "error");
    if (err.code === "FAIL_CLOSED_NO_EXIT_RELAY") {
      switchTab("exit");
    }
  }
}

function setupEntropyPad() {
  const pad = $("entropy-pad");
  const canvas = $("entropy-canvas");
  const pctEl = $("entropy-pct");
  const bytes = new Uint8Array(256);
  crypto.getRandomValues(bytes);
  state.entropyPool = bytes;
  state.entropyLimit = 200 + bytes[11];

  const fit = () => {
    const rect = pad.getBoundingClientRect();
    canvas.width = Math.max(1, Math.round(rect.width));
    canvas.height = Math.max(1, Math.round(rect.height));
  };
  fit();
  window.addEventListener("resize", fit);

  const mixPoint = (ev) => {
    const rect = pad.getBoundingClientRect();
    const now = Date.now();
    if (state.entropyCount > 0 && now - state.entropyLastMs <= 40) return;
    const x = ev.clientX - rect.left;
    const y = ev.clientY - rect.top;
    const mixByte = (v) => {
      state.entropyPool[state.entropyPtr] ^= v & 255;
      state.entropyPtr = (state.entropyPtr + 1) % state.entropyPool.length;
    };
    mixByte(now);
    mixByte(now >>> 8);
    mixByte(now >>> 16);
    mixByte(now >>> 24);
    const spot = Math.round(ev.clientX * ev.clientY);
    mixByte(spot);
    mixByte(spot >> 8);
    state.entropyLastMs = now;
    state.entropyCount += 1;

    const ctx = canvas.getContext("2d");
    if (ctx) {
      ctx.fillStyle = "#ff4b3a";
      ctx.beginPath();
      ctx.arc(x, y, 4, 0, Math.PI * 2);
      ctx.fill();
    }
    const pct = Math.min(100, Math.round((state.entropyCount / state.entropyLimit) * 100));
    pctEl.textContent = `${pct}%`;
  };

  pad.addEventListener("pointerdown", (ev) => {
    state.entropyHeld = true;
    mixPoint(ev);
  });
  pad.addEventListener("pointermove", (ev) => {
    if (state.entropyHeld) mixPoint(ev);
  });
  window.addEventListener("pointerup", () => {
    state.entropyHeld = false;
  });
}

async function boot() {
  if (window.__FT_BROWSER_SESSION__ && window.__FT_BROWSER_SESSION__.sessionToken && window.__FT_BROWSER_SESSION__.serverXPub) {
    state.sessionToken = window.__FT_BROWSER_SESSION__.sessionToken;
    state.serverXPubHex = window.__FT_BROWSER_SESSION__.serverXPub;
  } else {
    const bootResp = await fetch("/api/bootstrap");
    const bootJson = await bootResp.json();
    state.sessionToken = bootJson.sessionToken;
    state.serverXPubHex = bootJson.serverXPubHex;
  }

  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  $("pill-mode").addEventListener("click", () => switchTab("identity"));
  $("pill-exit").addEventListener("click", () => switchTab("exit"));
  $("pill-lock").addEventListener("click", () => {
    if (state.lastTls) renderTlsReport(state.lastTls);
    else if (state.lastDinsCert) {
      $("tls-output").innerHTML = `<h3>Verified DINS Cryptographic Proof</h3><pre class="pre-box">${escapeHtml(JSON.stringify(state.lastDinsCert, null, 2))}</pre>`;
    }
    switchTab("tls");
  });

  $("omnibox-form").addEventListener("submit", (e) => {
    e.preventDefault();
    navigateTo($("omnibox-input").value.trim() || "dins://rebel.tomato/");
  });
  $("btn-home").addEventListener("click", () => navigateTo("dins://rebel.tomato/"));
  $("btn-gopher-root").addEventListener("click", () => navigateTo("gopher://gopher.rebel.tomato/1/"));

  document.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.addEventListener("click", () => navigateTo(btn.dataset.nav));
  });

  document.querySelectorAll(".facet-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      state.activeScope = btn.dataset.scope;
      const q = $("omnibox-input").value.trim() || "tomato";
      const res = await rpc("search.query", { query: q, scope: state.activeScope });
      renderSearchResults(res);
    });
  });

  $("btn-inspect-tls").addEventListener("click", async () => {
    showAlert("");
    try {
      const res = await rpc("tls.inspect", { target: $("tls-target").value.trim() });
      state.lastTls = res.tls;
      renderTlsReport(res.tls);
    } catch (err) {
      showAlert(err.message, "error");
    }
  });

  $("btn-activate-vpn").addEventListener("click", async () => {
    showAlert("");
    try {
      const res = await rpc("exit.configureVpn", {
        providerId: state.selectedProvider,
        protocol: $("vpn-proto").value,
        rawConfig: $("vpn-config").value,
        publicRelay: $("chk-public-relay").checked,
        tsukubaLogAck: $("chk-tsukuba-ack").checked,
      });
      $("exit-result-box").textContent = JSON.stringify(res, null, 2);
      showAlert(`Exit Relay active: ${res.gate.routeLabel}`, "success");
      await refreshStatus();
    } catch (err) {
      showAlert(err.message, "error");
    }
  });

  $("btn-use-public-pool").addEventListener("click", async () => {
    showAlert("");
    try {
      const res = await rpc("exit.selectPublicPool");
      $("exit-result-box").textContent = JSON.stringify(res, null, 2);
      showAlert(`Routing clearnet via Public Exit Pool: ${res.gate.routeLabel}`, "success");
      await refreshStatus();
    } catch (err) {
      showAlert(err.message, "error");
    }
  });

  $("btn-disable-exit").addEventListener("click", async () => {
    const res = await rpc("exit.disable");
    $("exit-result-box").textContent = JSON.stringify(res, null, 2);
    showAlert("Exit Relay disabled. Clearnet egress is now FAIL-CLOSED (.tomato DINS only).", "info");
    await refreshStatus();
  });

  $("btn-sim-drop").addEventListener("click", async () => {
    const res = await rpc("exit.simulateDrop");
    $("exit-result-box").textContent = JSON.stringify(res, null, 2);
    showAlert("2s Watchdog tunnel drop triggered -> instant EXIT-REVOKE & FAIL-CLOSED.", "error");
    await refreshStatus();
  });

  const handleBurn = async (wipeDisk) => {
    const res = await rpc("identity.burn", { wipeDisk });
    $("ceremony-phrase").value = "";
    showAlert(`Session burned (#${res.burnCount}). All RAM secrets zeroized; fresh amnesic Destructive identity active.`, "info");
    await refreshStatus();
    await navigateTo("dins://rebel.tomato/");
  };
  $("btn-burn-top").addEventListener("click", () => handleBurn(false));
  $("btn-burn-ram").addEventListener("click", () => handleBurn(false));
  $("btn-burn-disk").addEventListener("click", () => handleBurn(true));

  $("btn-gen-phrase").addEventListener("click", async () => {
    showAlert("");
    const res = await rpc("identity.generatePhrase", {
      entropyPool: Array.from(state.entropyPool || []),
    });
    $("ceremony-phrase").value = res.phrase;
    showAlert(`Generated Android-compatible 24-word phrase (Shannon audit: ${res.audit.shannonBitsPerByte} bits/byte across 4 sources).`, "success");
  });

  $("btn-establish-persistent").addEventListener("click", async () => {
    showAlert("");
    try {
      const res = await rpc("identity.establishPersistent", {
        phrase: $("ceremony-phrase").value.trim(),
        entropyPool: Array.from(state.entropyPool || []),
        handle: $("ceremony-handle").value.trim() || "rebel",
      });
      $("ceremony-phrase").value = res.phrase;
      showAlert(`Persistent Mode active (${res.certificates.browserDomain}) — all security certs minted & encrypted vault.ftb saved (0600).`, "success");
      await refreshStatus();
    } catch (err) {
      showAlert(err.message, "error");
    }
  });

  $("btn-unlock-vault").addEventListener("click", async () => {
    showAlert("");
    try {
      const res = await rpc("identity.unlockPersistent", { phrase: $("ceremony-phrase").value.trim() });
      showAlert(`Persistent vault unlocked (${res.identity.handle}) · Restored ${res.restoredDocs} encrypted search docs.`, "success");
      await refreshStatus();
    } catch (err) {
      showAlert(err.message, "error");
    }
  });

  $("btn-run-crawl").addEventListener("click", async () => {
    showAlert("");
    const seeds = $("crawl-seeds").value.split("\n").map((s) => s.trim()).filter(Boolean);
    const res = await rpc("crawler.run", {
      seeds,
      maxDepth: 2,
      maxPages: 25,
      includeClearnet: $("chk-crawl-clearnet").checked,
    });
    $("crawler-stats").textContent = JSON.stringify(res, null, 2);
    showAlert(`ZK-Gopher Crawl complete: ${res.crawledCount} pages indexed, ${res.skippedCount} skipped.`, "success");
  });

  $("btn-export-shard").addEventListener("click", async () => {
    const res = await rpc("crawler.exportSwarmShard");
    $("crawler-stats").textContent = JSON.stringify(res, null, 2);
    showAlert(`Exported blinded ZK-Gopher RS(4,2) Swarm Shard: ${res.cellCount} cells x ${res.cellBytes} B (${res.blindedTermCount} blinded terms, zero plaintext).`, "success");
  });

  setupEntropyPad();
  await loadProviders();
  await refreshStatus();
  await navigateTo("dins://rebel.tomato/");
}

boot().catch((err) => showAlert(`Bootstrap failed: ${err.message}`, "error"));
