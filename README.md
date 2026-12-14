# Flying Tomato Windows Browser (`v0.01`)

![Flying Tomato Rebel Mascot](./ui/logo.png)

Release **0.01** (wire protocol version **0.01**, Contract **1**). Purely native **Windows 10 / 11** browser built on the Flying Tomato **Decentralized Identity Naming System (DINS)** — resolving `.tomato` domains and RFC 1436 Gophermaps strictly over zero-knowledge I2P garlic routing inside a hardened **Microsoft Edge WebView2 + DPAPI** shell, while providing reverse-compatible clearnet `https://` browsing and live **TLS 1.3 `X25519MLKEM768`** certificate inspection exclusively through a fail-closed **Private or Public Exit Relay**.

---

## What's All This Flying Tomato Business?

Ever wonder why a winged pirate tomato is hurtling straight at the surveillance Internet?

Because the modern web still forces you to trade your IP address, your DNS history, your phone metadata, and your wallet activity to centralized gatekeepers—and even legacy anonymity tools like Tor still wrestle with centralized directory authorities, single-circuit traffic correlation, plaintext local overlays, and harvest-now-decrypt-later quantum eavesdropping.

**Flying Tomato (`v0.01`)** is a rebellious, post-quantum peer-to-peer network engineered from scratch to replace that fragile stack with one cohesive, zero-IP ecosystem—where a single **24-word recovery phrase** deterministically unlocks everything you need to communicate, browse, transact, and self-host without ever leaking your network location:

- **Sovereign `.tomato` DINS Naming (Zero ICANN, Zero IP):** The **Decentralized Identity Naming System (DINS)** maps human-readable addresses like `crazymonkey.tomato` or `dins://rebel.tomato` through blinded `scrypt` tokens and a Genesis-anchored Merkle-DAG (`05/Dec/2026` *Times* Genesis Leaf-0) with dual `Ed25519 + NIST FIPS 205 SLH-DSA-SHA2-128f` proofs. Sites default to **Private** (exact-address only) or opt in to **Public Searchable** discovery via embedded ZK-Gopher search.
- **Mandatory-Garlic VoDINS Calls & Messaging:** Real-time **Voice over DINS (`ft-vodins-pq-v1`)** and messaging run *always* over zero-knowledge garlic routing with hybrid `X25519 + ML-KEM-768` (FIPS 203) ratchets and constant-rate 160-byte cover padding—no clearnet fallback, no WebRTC IP leaks.
- **Self-Healing Garlic Data Swarms:** Files, mailboxes, and `.tomato` web pages are striped into blinded 512-byte **Reed-Solomon `RS(4,2)`** shards across a three-tier weighted fair queuing mesh (`0x1098` passive / `0xe9dc` active / `0xeadd` miner).
- **Post-Quantum DeFi & Blockchain Bridge:** Two-layer **`X25519MLKEM768`** (`0x11EC`) DINS-to-IP tunneling lets your local wallet fetch Chainlink/Uniswap v3 quotes and broadcast locally signed Ethereum, Bitcoin, and Solana transactions without your IP ever touching an RPC node—and without any relay ever seeing your keys.
- **Encrypted Debian Containers & Fail-Closed 15-VPN Exit Mesh:** Spin up two-level seed-derived **LUKS2** isolated Debian virtual machines to host live `.tomato` blogs or services, and browse clearnet or Debian APT mirrors strictly through a fail-closed **Private or Public Community VPN Exit Relay** (supporting 15 API-enabled VPN providers).

Curious? Pick a browser to explore `.tomato` sites in minutes, run a full node on Linux, macOS, or Windows to strengthen the mesh, install the serverless-resilient Android client, or dive into the **39-page Technical White Paper** by **Hastiin Hóyą́**.

### Explore the Flying Tomato `v0.01` Ecosystem

| Distribution | Platform / Role | Repository |
| :--- | :--- | :--- |
| **Linux Full Node** | Canonical Root — Full Node, Encrypted 14-Workspace GUI & `--headless` Server | [`mickpister/flying-tomato-full-node`](https://github.com/mickpister/flying-tomato-full-node) |
| **macOS Full Node** | Purely Native Apple Silicon/Intel Full Node, Swift `WKWebView` GUI & Headless Server | [`mickpister/flying-tomato-full-node-mac`](https://github.com/mickpister/flying-tomato-full-node-mac) |
| **Windows Full Node** | Purely Native Windows Full Node, Edge WebView2 + DPAPI GUI & Headless Server | [`mickpister/flying-tomato-full-node-windows`](https://github.com/mickpister/flying-tomato-full-node-windows) |
| **Android Handset** | Serverless-Resilient P2P Messenger, VoDINS Phone, Data Swarm & Web3 Wallet | [`mickpister/flying-tomato-android`](https://github.com/mickpister/flying-tomato-android) |
| **Linux Browser** | Dual-Mode `.tomato` DINS, ZK-Gopher Search & Fail-Closed Exit-Relay Browser (Debian/Ubuntu) | [`mickpister/flying-tomato-linux-browser`](https://github.com/mickpister/flying-tomato-linux-browser) |
| **Windows Browser** | Native Edge WebView2 + DPAPI `.tomato` DINS & Fail-Closed Exit-Relay Browser | [`mickpister/flying-tomato-windows-browser`](https://github.com/mickpister/flying-tomato-windows-browser) |
| **macOS Browser** | Native Cocoa `WKWebView` + Keychain `.tomato` DINS & Fail-Closed Exit-Relay Browser | [`mickpister/flying-tomato-mac-browser`](https://github.com/mickpister/flying-tomato-mac-browser) |
| **Bitcoin Full Node** | Standalone Post-Quantum Bitcoin Core (`2mato1z...` / Dual-Mode P2TR+Annex) with Embedded C++20 Flying Tomato Full Node | [`mickpister/bitcoin-flying-tomato`](https://github.com/mickpister/bitcoin-flying-tomato) |
| **Technical White Paper** | 39-Page Architecture Specification & Formal Proofs by **Hastiin Hóyą́** (9 TikZ Diagrams) | [`whitepaper/flying-tomato-whitepaper.pdf`](./whitepaper/flying-tomato-whitepaper.pdf) |

---

## Core Architecture & Guarantees

### 1. Native Windows Security Shell (`win/`)
- **Hardened Microsoft Edge WebView2 + DPAPI (`win/FlyingTomatoBrowser.cs`):**
  - Auto-launches the encrypted loopback engine (`127.0.0.1:8790`) with hidden console, reads the NTFS ACL-locked `browser-session.json`, and injects `window.__FT_BROWSER_SESSION__` at document creation.
  - Enforces a **strict loopback-only `NavigationStarting` guard** — WebView2 can never touch clearnet directly; every `.tomato` lookup and fail-closed Exit-Relay clearnet fetch travels end-to-end encrypted (`X25519 + HKDF-SHA256 + AES-256-GCM`) through the browser engine.
  - Uses an ephemeral `%TEMP%` WebView2 `UserDataFolder` wiped on window close, disables DevTools/autofill, denies all hardware permission prompts, and bridges **Windows DPAPI (`DataProtectionScope.CurrentUser`)** for optional Persistent Mode unlock.
- **NTFS Owner-Only ACL Locking (`win/windows-browser.mjs`):**
  - Persists vaults under `%LOCALAPPDATA%\FlyingTomatoBrowser` locked strictly to the current Windows user via `icacls /inheritance:r /grant:r <user>:(R,W)`.
  - Generates a hardened **Windows Defender Firewall (`New-NetFirewallRule`)** fail-closed kill-switch script restricting clearnet traffic strictly to the active VPN adapter (`-InterfaceAlias`).

### 2. Dual Private Browser & Cryptographic Parental DINS Ownership
- **Sovereign `.tomato` DINS Mode (Always-Garlic, Default):**
  - Resolves clean top-level `.tomato` domains (`depth === 0`, e.g. `dins://alice.tomato`, `dins://digitalproducts.tomato`) claimed FCFS directly under the owner's cryptographic parental key (`parentalHash` + `childHash` + `edPub`), anchored to Leaf 0 (`MERKLE_GENESIS_ROOT`, `05/Dec/2026`) with dual `Ed25519 + NIST FIPS 205 SLH-DSA-SHA2-128f` proofs.
  - **Private-by-Default vs. Opt-In Public Searchable:** Every `.tomato` domain defaults to **Private** (exact-address-only via blinded `scrypt` token `tk`, never indexed into ZK-Gopher Search). Only domains with an owner-signed opt-in `ft-dins-public-listing-v1` (dual-signed by `edPub` + per-token `tkPub`) appear in `dins-directory` and ZK-Gopher Search; publishing a zero-plaintext `makePrivateDinsSwitch` tombstone purges them immediately.
- **Fail-Closed Clearnet Mode (15 Verified API+Key VPNs + Public Exit Pool):**
  - Clearnet websites (`https://`, `http://`, clearnet `gopher://`) and remote TLS certificate reads are **strictly blocked (`FAIL_CLOSED_NO_EXIT_RELAY`)** unless routed through a sanitized Private/Public VPN Exit Relay or verified community `ft-public-exit-lsa-v1` pool relay monitored by the **2-second watchdog**.

### 3. Android-Compatible 24-Word Ceremony & Destructive vs. Persistent Modes
- **Destructive Mode (Default):** RAM-only ephemeral identity + owner-locked `%TEMP%` federation dir wiped & zeroized (`fill(0)`) on Burn Session or exit.
- **Persistent Mode:** Uses byte-identical Android APK `phrase.ts` 24-word deck encoding (`encodeBip` / `openBip` / `phraseSeed` / `phoneFromMnemonic`) seeded by a **4-source anti-collapse Windows entropy harvester** (interactive pointer/timing pad + Windows CNG `BCryptGenRandom` + independent WebCrypto `getRandomValues` + 64-sample nanosecond `hrtime` jitter) to mint all cryptographic certificates and an AES-256-GCM `vault.ftb`.

### 4. Full-Node-Identical Network Merge (`core/fednet.mjs`) & Autonomous ZK-Gopher Search
- Shares **100% SHA-256 byte-identical** `core/` (`protocol.mjs`, `contract.mjs`, `nodeid.mjs`, `dins-cert.mjs`, `dins-bridge.mjs`, `dins-bridge-tls.mjs`, `voip-engine.mjs`, `exit-vpn.mjs`, `swarm.mjs`, `fednet.mjs`) with `flying-tomato-full-node-windows`.
- Embedded autonomous search engine combining **BM25F**, **128-dim Semantic Cosine**, **25-round Cryptographically-Weighted PageRank + 15-round HITS**, **64-bit SimHash** dedupe, and blinded `HMAC-SHA256` `RS(4,2)` 512-byte Data Swarm shards — zero Google APIs.

---

## Quick Start (Windows 10 / 11 PowerShell)

```powershell
git clone https://github.com/mickpister/flying-tomato-windows-browser.git
cd flying-tomato-windows-browser

# One-click Windows install (Destructive default, Start Menu + Desktop Rebel Mascot shortcuts)
.\win\install-win-browser.ps1

# Optional: compile native .NET 8 Edge WebView2 shell (`win\dist\FlyingTomatoBrowser.exe`)
.\win\install-win-browser.ps1 -BuildNativeShell

# Launch Destructive (RAM-Only) or Persistent mode
.\bin\ft-browser-win.cmd --destructive
.\bin\ft-browser-win.cmd --persistent

# Run headless ZK-Gopher crawler over .tomato DINS & Gopher seeds
.\bin\ft-browser-win.cmd --headless-crawler

# Run complete verification suite
npm test
```

## Technical White Paper
The complete 39-page Flying Tomato `v0.01` Technical White Paper (PDF, 9 vector TikZ schematics, 34 references) is bundled in [`whitepaper/flying-tomato-whitepaper.pdf`](./whitepaper/flying-tomato-whitepaper.pdf).

---

## License, Attribution & Security

- **Author & Copyright:** `Copyright (c) 2026 Hastiin Hóyą́`
- **License:** Governed by the **Modified Conditional MIT License** in [`LICENSE`](./LICENSE), covering all software, internal cryptographic and networking functionality, forks, derivative works, and the Technical White Paper (`whitepaper/flying-tomato-whitepaper.pdf`). **Hastiin Hóyą́** retains full modification and revocation rights (with prior compliant releases grandfathered unless post-notification utilization is initiated, and permanent unfettered MIT rights reserved for non-commercial academic research and study with no financial gain).
- **Security Disclosures:** See [`SECURITY.md`](./SECURITY.md) for responsible cryptographic and zero-IP vulnerability reporting.

## Discoverability & Related Topics

`tor-alternative` · `tor-replacement` · `tor-browser-alternative` · `onion-routing-replacement` · `garlic-routing` · `i2p-network` · `anonymous-browser` · `darknet-browser` · `censorship-resistant-network` · `zero-ip-networking` · `post-quantum-cryptography` · `ml-kem-768` · `x25519mlkem768` · `slh-dsa` · `zero-knowledge-proofs` · `merkle-dag-ledger` · `end-to-end-encrypted-messenger` · `decentralized-dns` · `dins` · `tomato-domains` · `encrypted-voip` · `vodins` · `private-web-browser` · `luks2-encrypted-containers` · `vpn-exit-relay` · `p2p-mesh-network` · `reed-solomon-data-swarm` · `uniswap-v3-privacy` · `defi-privacy-bridge` · `sovereign-digital-identity`
