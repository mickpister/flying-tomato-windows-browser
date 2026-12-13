import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  createWindowsEphemeralDir,
  currentWindowsPrincipal,
  findWindowsBrowserShell,
  generateWindowsExitKillSwitchPs1,
  restrictWindowsDirAcl,
  restrictWindowsFileAcl,
  winBrowserDataDir,
} from "../win/windows-browser.mjs";
import { createDinsBrowserApp } from "../src/browser-server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function httpGetJson(url) {
  return new Promise((resolve, reject) => {
    http
      .get(url, (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) }));
      })
      .on("error", reject);
  });
}

test("win/windows-browser.mjs: %LOCALAPPDATA% paths, NTFS ACL helpers, ephemeral %TEMP% dir, and Windows Defender kill-switch", () => {
  const dataDir = winBrowserDataDir({
    platform: "win32",
    env: { LOCALAPPDATA: "C:\\Users\\Alice\\AppData\\Local" },
  });
  assert.equal(dataDir, "C:\\Users\\Alice\\AppData\\Local\\FlyingTomatoBrowser");

  assert.equal(currentWindowsPrincipal({ USERDOMAIN: "WORKGROUP", USERNAME: "Alice" }), "WORKGROUP\\Alice");
  assert.equal(currentWindowsPrincipal({ USERNAME: "Alice" }), "Alice");
  assert.equal(currentWindowsPrincipal({}), "*S-1-3-4");

  const eph = createWindowsEphemeralDir("ft-win-test-eph-");
  try {
    assert.equal(fs.existsSync(eph), true);
    assert.equal(restrictWindowsDirAcl(eph), true);
    const secretFile = path.join(eph, "secret.json");
    fs.writeFileSync(secretFile, '{"ok":true}');
    assert.equal(restrictWindowsFileAcl(secretFile), true);
  } finally {
    fs.rmSync(eph, { recursive: true, force: true });
  }

  const shell = findWindowsBrowserShell({ installDir: "C:\\NonExistentDir", env: {} });
  assert.equal(typeof shell.binary, "string");
  assert.ok(shell.binary.toLowerCase().endsWith("msedge.exe"));

  const ps1 = generateWindowsExitKillSwitchPs1({
    vpnAdapterName: "Mullvad-WG0",
    browserPort: 8790,
    i2pSamPort: 7656,
    fullNodePort: 8787,
  });
  assert.ok(ps1.includes("#Requires -RunAsAdministrator"));
  assert.ok(ps1.includes("New-NetFirewallRule"));
  assert.ok(ps1.includes("-InterfaceAlias $VpnAdapter"));
  assert.ok(ps1.includes("Mullvad-WG0"));
  assert.ok(ps1.includes("-RemoteAddress 127.0.0.1 -RemotePort 8790"));
  assert.ok(ps1.includes("-Direction Inbound -Action Block -Protocol TCP -LocalPort 8790"));

  // Command injection in adapter name or out-of-range port must throw
  assert.throws(() => generateWindowsExitKillSwitchPs1({ vpnAdapterName: "bad; calc.exe" }), /Invalid Windows VPN adapter name/);
  assert.throws(() => generateWindowsExitKillSwitchPs1({ browserPort: 80 }), /Invalid browserPort/);
});

test("Native Windows C# Edge WebView2 shell, PowerShell installer, .cmd launcher & Rebel Pirate Mascot app.ico", () => {
  const cs = fs.readFileSync(path.join(ROOT, "win", "FlyingTomatoBrowser.cs"), "utf8");
  assert.ok(cs.includes("CoreWebView2Environment.CreateAsync"), "WebView2 must isolate ephemeral UserDataFolder");
  assert.ok(cs.includes("AreDevToolsEnabled = false"), "WebView2 DevTools must be disabled");
  assert.ok(cs.includes("uri.Host != \"127.0.0.1\""), "WebView2 must enforce strict loopback-only NavigationStarting");
  assert.ok(cs.includes("CoreWebView2PermissionState.Deny"), "WebView2 must deny host permission prompts");
  assert.ok(cs.includes("DataProtectionScope.CurrentUser"), "WebView2 shell must bridge Windows DPAPI");
  assert.ok(cs.includes("__FT_BROWSER_SESSION__"), "WebView2 shell must inject session descriptor at document creation");

  const csproj = fs.readFileSync(path.join(ROOT, "win", "FlyingTomatoBrowser.csproj"), "utf8");
  assert.ok(csproj.includes("<TargetFramework>net8.0-windows</TargetFramework>"));
  assert.ok(csproj.includes("<ApplicationIcon>app.ico</ApplicationIcon>"));

  const ps1 = fs.readFileSync(path.join(ROOT, "win", "install-win-browser.ps1"), "utf8");
  assert.ok(ps1.includes("icacls"));
  assert.ok(ps1.includes("-HeadlessCrawler"));
  assert.ok(ps1.includes("-DryRun"));

  const cmd = fs.readFileSync(path.join(ROOT, "bin", "ft-browser-win.cmd"), "utf8");
  assert.ok(cmd.includes("FlyingTomatoBrowser.exe"));
  assert.ok(cmd.includes("--headless-crawler"));

  assert.ok(fs.statSync(path.join(ROOT, "win", "app.ico")).size > 10_000, "Rebel Pirate Mascot app.ico must exist");
  assert.ok(fs.statSync(path.join(ROOT, "ui", "favicon.ico")).size > 10_000, "UI favicon.ico must exist");
  assert.equal(fs.existsSync(path.join(ROOT, "debian")), false, "Purely native Windows build must not ship Debian packaging");
});

test("Windows browser-server.mjs: /api/health, ACL-locked browser-session.json lifecycle, and win.killSwitchPs1 IPC", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-win-srv-"));
  const app = createDinsBrowserApp({ port: 0, dataDir: tmpDir, initialMode: "destructive" });
  try {
    const info = await app.start();
    assert.ok(info.sessionFilePath && fs.existsSync(info.sessionFilePath), "start() must emit ACL-locked browser-session.json");
    const sess = JSON.parse(fs.readFileSync(info.sessionFilePath, "utf8"));
    assert.equal(sess.port, info.port);
    assert.equal(sess.sessionToken, info.sessionToken);
    assert.equal(sess.serverXPub, info.serverXPubHex);

    const health = await httpGetJson(`${info.url}/api/health`);
    assert.equal(health.status, 200);
    assert.equal(health.body.ok, true);
    assert.equal(health.body.platform, "windows");

    const st = await app.dispatchAction("status");
    assert.equal(st.platform, "windows");

    const ks = await app.dispatchAction("win.killSwitchPs1", { vpnAdapterName: "ProtonVPN" });
    assert.equal(ks.ok, true);
    assert.ok(ks.script.includes("ProtonVPN"));

    const sf = info.sessionFilePath;
    await app.stop();
    assert.equal(fs.existsSync(sf), false, "stop() must unlink browser-session.json cleanly");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
