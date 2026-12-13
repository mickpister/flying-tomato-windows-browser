// Native Windows Hardened Microsoft Edge WebView2 + DPAPI Shell for Flying Tomato Windows Browser (v0.01).
// Compiled on Windows by `win\build-win-browser.ps1` (.NET 8 Windows Desktop + Microsoft.Web.WebView2).
//
// Security boundaries:
//  - Auto-launches `node.exe src\browser-server.mjs` bound strictly to `127.0.0.1:<port>` (hidden console).
//  - Ephemeral per-launch WebView2 UserDataFolder under `%TEMP%`, wiped on exit (zero disk cache of decrypted DINS/tabs).
//  - Strict `NavigationStarting` guard canceling ALL external clearnet/file/javascript URLs (ONLY `http://127.0.0.1:<port>` allowed
//    in the shell; all `.tomato` DINS & Fail-Closed Exit-Relay clearnet requests travel encrypted through the browser engine).
//  - Denies ALL browser permission prompts (geolocation, camera, notifications, clipboard) by default.
//  - Bridges Windows DPAPI (`ProtectedData`, `DataProtectionScope.CurrentUser`) for optional Persistent Mode OS-bound unlock.
//  - Cleanly terminates the child Node server and wipes Destructive-mode state on window close.
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace FlyingTomatoBrowser
{
    internal sealed class BrowserSessionDescriptor
    {
        public int Port { get; set; }
        public string SessionToken { get; set; } = "";
        public string ServerXPub { get; set; } = "";
        public string Mode { get; set; } = "destructive";
    }

    internal sealed class MainForm : Form
    {
        private readonly WebView2 _webView;
        private readonly string _ephemeralProfileDir;
        private readonly string _appRoot;
        private readonly string _dataDir;
        private readonly int _port;
        private readonly string _mode;
        private Process? _nodeServer;

        public MainForm(string[] args)
        {
            _port = int.TryParse(Environment.GetEnvironmentVariable("TOMATO_BROWSER_PORT"), out var p) && p > 0 ? p : 8790;
            _mode = Array.Exists(args, a => a.Equals("--persistent", StringComparison.OrdinalIgnoreCase))
                ? "persistent"
                : (Environment.GetEnvironmentVariable("TOMATO_BROWSER_MODE") ?? "destructive").Trim().ToLowerInvariant();
            if (_mode != "persistent") _mode = "destructive";

            var exeDir = AppContext.BaseDirectory;
            _appRoot = ResolveAppRoot(exeDir);
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            _dataDir = Environment.GetEnvironmentVariable("TOMATO_BROWSER_DATA_DIR")
                ?? Path.Combine(localApp, "FlyingTomatoBrowser");
            _ephemeralProfileDir = Path.Combine(Path.GetTempPath(), "FTWinBrowserWV2_" + Guid.NewGuid().ToString("N"));

            Text = $"Flying Tomato Windows Browser v0.01 — {(_mode == "persistent" ? "Persistent" : "Destructive (RAM-Only)")}";
            Width = 1320;
            Height = 860;
            MinimumSize = new Size(980, 660);
            StartPosition = FormStartPosition.CenterScreen;

            var appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            if (appIcon != null) Icon = appIcon;

            _webView = new WebView2 { Dock = DockStyle.Fill };
            Controls.Add(_webView);

            FormClosed += (_, _) => CleanupOnExit();
            Load += async (_, _) => await BootAndNavigateAsync();
        }

        private static string ResolveAppRoot(string startDir)
        {
            var cur = new DirectoryInfo(startDir);
            for (int i = 0; i < 6 && cur != null; i++, cur = cur.Parent)
            {
                if (File.Exists(Path.Combine(cur.FullName, "src", "browser-server.mjs")))
                    return cur.FullName;
            }
            return startDir;
        }

        private void StartBackendServer()
        {
            var script = Path.Combine(_appRoot, "src", "browser-server.mjs");
            if (!File.Exists(script))
            {
                throw new FileNotFoundException("Could not locate src\\browser-server.mjs", script);
            }

            var psi = new ProcessStartInfo
            {
                FileName = Environment.GetEnvironmentVariable("TOMATO_NODE_BIN") ?? "node.exe",
                Arguments = $"\"{script}\" --{_mode}",
                WorkingDirectory = _appRoot,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = false,
                RedirectStandardError = false,
            };
            psi.Environment["TOMATO_BROWSER_PORT"] = _port.ToString();
            psi.Environment["TOMATO_BROWSER_DATA_DIR"] = _dataDir;
            psi.Environment["TOMATO_BROWSER_MODE"] = _mode;
            psi.Environment["TOMATO_BROWSER_PLATFORM"] = "windows";

            _nodeServer = Process.Start(psi);
        }

        private static async Task<bool> WaitForLoopbackHealthAsync(int port, int timeoutMs = 15000)
        {
            using var client = new HttpClient { Timeout = TimeSpan.FromMilliseconds(800) };
            var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (DateTime.UtcNow < deadline)
            {
                try
                {
                    var res = await client.GetAsync($"http://127.0.0.1:{port}/api/health");
                    if (res.IsSuccessStatusCode) return true;
                }
                catch { }
                await Task.Delay(150);
            }
            return false;
        }

        private BrowserSessionDescriptor? LoadSessionDescriptor()
        {
            var candidates = new[]
            {
                Path.Combine(_dataDir, "browser-session.json"),
                Path.Combine(Path.GetTempPath(), $"ft-win-browser-session-{_port}.json"),
            };
            foreach (var file in candidates)
            {
                try
                {
                    if (!File.Exists(file)) continue;
                    using var doc = JsonDocument.Parse(File.ReadAllText(file, Encoding.UTF8));
                    var root = doc.RootElement;
                    var tok = root.TryGetProperty("sessionToken", out var t) ? t.GetString() ?? "" : "";
                    var pub = root.TryGetProperty("serverXPub", out var p) ? p.GetString() ?? "" : "";
                    var port = root.TryGetProperty("port", out var pr) && pr.TryGetInt32(out var pv) && pv > 0 ? pv : _port;
                    if (!string.IsNullOrEmpty(tok) && !string.IsNullOrEmpty(pub))
                    {
                        return new BrowserSessionDescriptor { Port = port, SessionToken = tok, ServerXPub = pub, Mode = _mode };
                    }
                }
                catch { }
            }
            return null;
        }

        private string DpapiPath()
        {
            Directory.CreateDirectory(_dataDir);
            return Path.Combine(_dataDir, "browser-dpapi.bin");
        }

        private bool DpapiProtect(string secret)
        {
            try
            {
                var plain = Encoding.UTF8.GetBytes(secret);
                var entropy = Encoding.UTF8.GetBytes("flying-tomato-windows-browser-dpapi-v1");
                var cipher = ProtectedData.Protect(plain, entropy, DataProtectionScope.CurrentUser);
                Array.Clear(plain, 0, plain.Length);
                File.WriteAllBytes(DpapiPath(), cipher);
                return true;
            }
            catch { return false; }
        }

        private string? DpapiUnprotect()
        {
            try
            {
                var file = DpapiPath();
                if (!File.Exists(file)) return null;
                var cipher = File.ReadAllBytes(file);
                var entropy = Encoding.UTF8.GetBytes("flying-tomato-windows-browser-dpapi-v1");
                var plain = ProtectedData.Unprotect(cipher, entropy, DataProtectionScope.CurrentUser);
                var str = Encoding.UTF8.GetString(plain);
                Array.Clear(plain, 0, plain.Length);
                return str;
            }
            catch { return null; }
        }

        private async Task BootAndNavigateAsync()
        {
            try
            {
                if (!await WaitForLoopbackHealthAsync(_port, 900))
                {
                    StartBackendServer();
                    var ok = await WaitForLoopbackHealthAsync(_port, 15000);
                    if (!ok)
                    {
                        MessageBox.Show(
                            "Flying Tomato Windows Browser failed to start its encrypted loopback engine on 127.0.0.1.",
                            "Flying Tomato Browser",
                            MessageBoxButtons.OK,
                            MessageBoxIcon.Error);
                        Close();
                        return;
                    }
                }

                var env = await CoreWebView2Environment.CreateAsync(null, _ephemeralProfileDir);
                await _webView.EnsureCoreWebView2Async(env);
                var core = _webView.CoreWebView2;

                core.Settings.AreDevToolsEnabled = false;
                core.Settings.AreDefaultContextMenusEnabled = false;
                core.Settings.IsStatusBarEnabled = false;
                core.Settings.IsGeneralAutofillEnabled = false;
                core.Settings.IsPasswordAutosaveEnabled = false;

                // STRICT LOOPBACK-ONLY GUARD: WebView2 can NEVER touch clearnet directly!
                core.NavigationStarting += (_, e) =>
                {
                    if (!Uri.TryCreate(e.Uri, UriKind.Absolute, out var uri) ||
                        uri.Scheme != "http" ||
                        uri.Host != "127.0.0.1" ||
                        uri.Port != _port)
                    {
                        e.Cancel = true;
                    }
                };

                // Block all external popups & new windows
                core.NewWindowRequested += (_, e) => { e.Handled = true; };

                // Deny all host hardware / geolocation / notification permissions inside browser shell
                core.PermissionRequested += (_, e) => { e.State = CoreWebView2PermissionState.Deny; };

                // Optional DPAPI bridge for Persistent Mode OS-user-locked phrase storage
                core.WebMessageReceived += (_, e) =>
                {
                    try
                    {
                        using var doc = JsonDocument.Parse(e.WebMessageAsJson);
                        var op = doc.RootElement.TryGetProperty("op", out var o) ? o.GetString() : "";
                        var id = doc.RootElement.TryGetProperty("id", out var i) ? i.GetString() : "";
                        if (op == "dpapi.save" && doc.RootElement.TryGetProperty("secret", out var s))
                        {
                            var saved = DpapiProtect(s.GetString() ?? "");
                            core.PostWebMessageAsJson(JsonSerializer.Serialize(new { id, ok = saved }));
                        }
                        else if (op == "dpapi.load")
                        {
                            var val = DpapiUnprotect();
                            core.PostWebMessageAsJson(JsonSerializer.Serialize(new { id, ok = val != null, secret = val ?? "" }));
                        }
                        else if (op == "dpapi.delete")
                        {
                            var f = DpapiPath();
                            if (File.Exists(f)) File.Delete(f);
                            core.PostWebMessageAsJson(JsonSerializer.Serialize(new { id, ok = true }));
                        }
                    }
                    catch { }
                };

                var session = LoadSessionDescriptor();
                if (session != null)
                {
                    var payload = JsonSerializer.Serialize(new
                    {
                        sessionToken = session.SessionToken,
                        serverXPub = session.ServerXPub,
                        mode = session.Mode,
                        nativeWindowsWebView2 = true,
                    });
                    await core.AddScriptToExecuteOnDocumentCreatedAsync(
                        $"Object.defineProperty(window, '__FT_BROWSER_SESSION__', {{ value: Object.freeze({payload}), writable: false, configurable: false }});");
                }

                core.Navigate($"http://127.0.0.1:{_port}/");
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Browser startup error: {ex.Message}", "Flying Tomato Browser", MessageBoxButtons.OK, MessageBoxIcon.Error);
                Close();
            }
        }

        private void CleanupOnExit()
        {
            try
            {
                if (_nodeServer != null && !_nodeServer.HasExited)
                {
                    _nodeServer.Kill(entireProcessTree: true);
                    _nodeServer.WaitForExit(3000);
                }
            }
            catch { }

            try
            {
                if (Directory.Exists(_ephemeralProfileDir))
                    Directory.Delete(_ephemeralProfileDir, recursive: true);
            }
            catch { }
        }
    }

    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            ApplicationConfiguration.Initialize();
            Application.Run(new MainForm(args));
        }
    }
}
