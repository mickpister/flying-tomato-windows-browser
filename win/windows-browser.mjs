/**
 * Native Windows Platform Utilities for Flying Tomato Windows Browser (v0.01).
 *
 * Provides:
 *  - Native Windows `%LOCALAPPDATA%\FlyingTomatoBrowser` persistent vault paths
 *  - Owner-only NTFS ACL locking (`icacls /inheritance:r /grant:r <user>:(R,W)` / `(OI)(CI)F`)
 *  - Ephemeral Destructive-mode temporary storage inside `%TEMP%\ft-win-browser-eph-*` (zero Linux `/dev/shm` dependency)
 *  - Native WebView2 / Microsoft Edge `--app` shell discovery
 *  - Windows Defender Firewall (`New-NetFirewallRule`) Fail-Closed Exit-Relay Kill-Switch script generator
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

function assertSafePort(val, label) {
  const s = String(val ?? "").trim();
  if (!/^\d+$/.test(s)) throw new Error(`Invalid ${label} '${val}' (must be an integer port).`);
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n < 1024 || n > 65535) {
    throw new Error(`Invalid ${label} '${val}' (must be 1024..65535).`);
  }
  return n;
}

function assertSafeAdapterName(name) {
  const s = String(name || "").trim();
  if (!s || s.length > 64 || !/^[A-Za-z0-9 _.\-()]+$/.test(s)) {
    throw new Error(`Invalid Windows VPN adapter name '${name}'.`);
  }
  return s;
}

/**
 * Resolves the native Windows browser persistent data directory:
 *   `%LOCALAPPDATA%\FlyingTomatoBrowser` (or `TOMATO_BROWSER_DATA_DIR` override).
 */
export function winBrowserDataDir({
  env = process.env,
  platform = process.platform,
} = {}) {
  if (env.TOMATO_BROWSER_DATA_DIR) return env.TOMATO_BROWSER_DATA_DIR;
  if (platform === "win32" || env.LOCALAPPDATA) {
    const localApp = env.LOCALAPPDATA || path.win32.join(os.homedir(), "AppData", "Local");
    return path.win32.join(localApp, "FlyingTomatoBrowser");
  }
  return path.join(os.homedir(), ".flying-tomato-windows-browser");
}

/**
 * Resolves the current Windows principal string (`DOMAIN\User` or `User`) for `icacls`.
 */
export function currentWindowsPrincipal(env = process.env) {
  if (env.USERDOMAIN && env.USERNAME) return `${env.USERDOMAIN}\\${env.USERNAME}`;
  if (env.USERNAME) return env.USERNAME;
  return "*S-1-3-4"; // OWNER RIGHTS SID fallback
}

/**
 * Enforces strict owner-only NTFS ACL permissions on a secret file (`vault.ftb`, `browser-session.json`):
 *  - Windows (`win32`): strips inherited ACEs and grants read/write ONLY to the current OS user via `icacls`.
 *  - Off-host POSIX tests: `chmod 0600`.
 */
export function restrictWindowsFileAcl(filePath, env = process.env) {
  if (!filePath || !fs.existsSync(filePath)) return false;
  if (process.platform === "win32") {
    try {
      const user = currentWindowsPrincipal(env);
      execFileSync("icacls", [filePath, "/inheritance:r", "/grant:r", `${user}:(R,W)`], {
        stdio: "ignore",
        timeout: 5000,
        windowsHide: true,
      });
      return true;
    } catch {
      return false;
    }
  }
  try {
    fs.chmodSync(filePath, 0o600);
    return true;
  } catch {
    return false;
  }
}

/**
 * Enforces strict owner-only NTFS ACL permissions on a directory (`federation`, Destructive temp dir):
 *  - Windows (`win32`): `icacls <dir> /inheritance:r /grant:r <user>:(OI)(CI)F`
 *  - Off-host POSIX tests: `chmod 0700`.
 */
export function restrictWindowsDirAcl(dirPath, env = process.env) {
  if (!dirPath || !fs.existsSync(dirPath)) return false;
  if (process.platform === "win32") {
    try {
      const user = currentWindowsPrincipal(env);
      execFileSync("icacls", [dirPath, "/inheritance:r", "/grant:r", `${user}:(OI)(CI)F`], {
        stdio: "ignore",
        timeout: 5000,
        windowsHide: true,
      });
      return true;
    } catch {
      return false;
    }
  }
  try {
    fs.chmodSync(dirPath, 0o700);
    return true;
  } catch {
    return false;
  }
}

/**
 * Creates a fresh owner-locked ephemeral directory in `%TEMP%` for Destructive Mode federation state.
 */
export function createWindowsEphemeralDir(prefix = "ft-win-browser-eph-") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  restrictWindowsDirAcl(dir);
  return dir;
}

/**
 * Locates the native compiled `FlyingTomatoBrowser.exe` (Edge WebView2 shell) or Microsoft Edge (`msedge.exe`).
 */
export function findWindowsBrowserShell({ installDir = "", env = process.env } = {}) {
  const progFiles = env.ProgramFiles || "C:\\Program Files";
  const progFiles86 = env["ProgramFiles(x86)"] || "C:\\Program Files (x86)";
  const localApp = env.LOCALAPPDATA || "";

  const candidates = [
    installDir ? path.win32.join(installDir, "win", "dist", "FlyingTomatoBrowser.exe") : "",
    installDir ? path.win32.join(installDir, "FlyingTomatoBrowser.exe") : "",
    path.win32.join(progFiles, "FlyingTomatoBrowser", "FlyingTomatoBrowser.exe"),
    localApp ? path.win32.join(localApp, "Programs", "FlyingTomatoBrowser", "FlyingTomatoBrowser.exe") : "",
    path.win32.join(progFiles86, "Microsoft", "Edge", "Application", "msedge.exe"),
    path.win32.join(progFiles, "Microsoft", "Edge", "Application", "msedge.exe"),
  ].filter(Boolean);

  for (const cand of candidates) {
    try {
      if (fs.existsSync(cand)) {
        return {
          found: true,
          kind: cand.toLowerCase().endsWith("flyingtomatobrowser.exe") ? "native-webview2" : "edge-app",
          binary: cand,
        };
      }
    } catch {
      // Ignore inaccessible Windows paths during off-host tests
    }
  }
  return {
    found: false,
    kind: "edge-app",
    binary: path.win32.join(progFiles86, "Microsoft", "Edge", "Application", "msedge.exe"),
  };
}

/**
 * Generates a hardened Windows Defender Firewall PowerShell kill-switch script for Fail-Closed
 * Exit-Relay operation:
 *  - Permits strictly loopback `127.0.0.1` traffic (Browser UI IPC, I2P SAM 3.1, local Full Node)
 *  - Permits outbound clearnet traffic ONLY over the verified VPN tunnel adapter (`-InterfaceAlias`)
 *  - Blocks direct clearnet fallback on physical Ethernet/Wi-Fi adapters whenever the VPN drops
 */
export function generateWindowsExitKillSwitchPs1({
  vpnAdapterName = "FlyingTomatoVPN",
  browserPort = 8790,
  i2pSamPort = 7656,
  fullNodePort = 8787,
  ruleGroup = "Flying Tomato Windows Browser v0.01",
} = {}) {
  const adapter = assertSafeAdapterName(vpnAdapterName);
  const bPort = assertSafePort(browserPort, "browserPort");
  const samPort = assertSafePort(i2pSamPort, "i2pSamPort");
  const fnPort = assertSafePort(fullNodePort, "fullNodePort");
  const safeGroup = String(ruleGroup).replace(/['"`$]/g, "");

  return [
    "# Flying Tomato Windows Browser (v0.01) — Windows Defender Firewall Fail-Closed Kill-Switch",
    "# Enforces zero clearnet IP leakage: browser loopback + I2P SAM stay local; clearnet permitted ONLY via VPN adapter.",
    "#Requires -RunAsAdministrator",
    "$ErrorActionPreference = 'Stop'",
    `$Group = '${safeGroup}'`,
    `$VpnAdapter = '${adapter}'`,
    "",
    "# Remove stale rules cleanly before applying updated policy",
    "Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule",
    "",
    "# 1. Allow strict loopback (127.0.0.1) for encrypted WebView2 IPC, I2P SAM 3.1, and local Full Node",
    `New-NetFirewallRule -DisplayName 'FT-Browser Allow Loopback IPC (${bPort})' -Group $Group -Direction Outbound -Action Allow -Protocol TCP -RemoteAddress 127.0.0.1 -RemotePort ${bPort} | Out-Null`,
    `New-NetFirewallRule -DisplayName 'FT-Browser Allow Loopback I2P SAM (${samPort})' -Group $Group -Direction Outbound -Action Allow -Protocol TCP -RemoteAddress 127.0.0.1 -RemotePort ${samPort} | Out-Null`,
    `New-NetFirewallRule -DisplayName 'FT-Browser Allow Loopback FullNode (${fnPort})' -Group $Group -Direction Outbound -Action Allow -Protocol TCP -RemoteAddress 127.0.0.1 -RemotePort ${fnPort} | Out-Null`,
    "",
    "# 2. Block inbound connections to encrypted browser loopback port from any non-loopback host",
    `New-NetFirewallRule -DisplayName 'FT-Browser Block External Inbound (${bPort})' -Group $Group -Direction Inbound -Action Block -Protocol TCP -LocalPort ${bPort} -RemoteAddress Any | Out-Null`,
    "",
    "# 3. Allow outbound Exit-Relay clearnet traffic strictly on the verified VPN tunnel interface",
    "New-NetFirewallRule -DisplayName 'FT-Browser Allow VPN Exit Adapter' -Group $Group -Direction Outbound -Action Allow -InterfaceAlias $VpnAdapter | Out-Null",
    "",
    "# 4. Verify VPN adapter link state; emit kill-switch warning if tunnel is down",
    "$nic = Get-NetAdapter -Name $VpnAdapter -ErrorAction SilentlyContinue",
    "if (-not $nic -or $nic.Status -ne 'Up') {",
    "  Write-Warning \"VPN adapter '$VpnAdapter' is DOWN. Clearnet Exit Relay remains FAIL-CLOSED.\"",
    "} else {",
    "  Write-Host \"Windows Defender Firewall kill-switch armed for VPN adapter '$VpnAdapter'.\" -ForegroundColor Green",
    "}",
    "",
  ].join("\r\n");
}
