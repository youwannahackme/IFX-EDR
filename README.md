<div align="center">
  <img src="frontend/public/ifx-logo.svg" alt="IFX Logo" width="88" height="88" />
  <h1>IFX</h1>
  <p><strong>Local-First Windows &amp; Linux Host Defense, Real-Time Telemetry, Forensic Vault &amp; Local AI Security Analyst</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20(x64%2FARM64)-db2777?style=for-the-badge" alt="Windows and Linux" />
    <img src="https://img.shields.io/badge/.NET-10.0%20Cross--Platform-9d174d?style=for-the-badge&logo=dotnet&logoColor=white" alt=".NET 10" />
    <img src="https://img.shields.io/badge/React-19%20%2B%20TypeScript-ec4899?style=for-the-badge&logo=react&logoColor=white" alt="React 19 + TypeScript" />
    <img src="https://img.shields.io/badge/Local%20AI-Ollama%20%2F%20Qwen3%208B-7e22ce?style=for-the-badge" alt="Ollama Local AI" />
    <img src="https://img.shields.io/badge/Vault-AES--256--GCM%20%2B%20DPAPI%2FSGLK1-059669?style=for-the-badge" alt="AES-256-GCM Encrypted" />
  </p>

  <p>
    <a href="#-key-capabilities">Capabilities</a> •
    <a href="#-architecture">Architecture</a> •
    <a href="#-quick-start">Quick Start</a> •
    <a href="#-automated-testing">Testing</a> •
    <a href="#-security--privacy-model">Security Model</a> •
    <a href="#-user-mode-boundaries">Boundaries</a>
  </p>
</div>

---

## ✨ Overview

**IFX** is a personal, local-first Endpoint Detection & Response (EDR) platform and real-time web operations console built for **Windows 10/11 (x64)** and **Linux (`x64` / `arm64`)**. It combines native Win32 and Linux `/proc` / `nftables` / `systemd` security telemetry, live geographic socket visualization, cryptographic Authenticode & ELF/package integrity verification, virtual-memory inspection, ransomware/infostealer tripwires, a tamper-evident encrypted forensic vault, and a strictly local, read-only AI Security Analyst powered by Ollama.

Designed with **rose-pink light** and **obsidian-plum dark** themes, IFX gives operators transparent, verifiable host visibility without cloud lock-in, kernel rootkits, or hidden telemetry.

---

## 🛡️ Key Capabilities

| Module | What IFX Monitors & Protects |
| :--- | :--- |
| **Security Overview** | Live process & socket telemetry chart, real-time WebSocket security event stream, and one-click **Personal Workstation Fortress** controls (clipboard wipe & instant workstation lock). |
| **Process Explorer** | Live Win32 process tree (`WMI` trace + `350ms` polling fallback), token elevation inspection (`FullAdmin` / `FilteredUser`), cached SHA-256 hashing, LOLBin & Base64 PowerShell command-line inspection, protected Kill / Suspend / Resume (`NtSuspendProcess`), and SHA-256 whitelisting with core OS safeguards. |
| **Network & Firewall** | Real-time **IPv4 & IPv6** TCP/UDP socket table (`GetExtendedTcpTable` / `GetExtendedUdpTable`), suspicious shell/LOLBin egress flagging, managed Windows Advanced Firewall (`netsh advfirewall`) blocking, and Windows OS DNS cache inspection with DGA Shannon entropy scoring. |
| **Global Threat & Connection Map** | 60 FPS interactive HTML5 Canvas world radar plotting live outbound connection arcs, host geolocation, distance/RTT telemetry, and destination ISP/country details via always-on GeoIP resolution with bounded caching (30-min positive / 5-min negative TTL). |
| **Autoruns & Persistence Monitor** | Deep inspection of Registry `Run`/`RunOnce`/`Policies\Explorer\Run`/`Winlogon` (including comma-chained `Userinit`/`Shell`), Startup folders (preserving `.lnk` arguments), **native Task Scheduler COM API (`Schedule.Service`)** covering hidden tasks, `ExecAction`, and `ComHandlerAction` CLSIDs, WMI `CommandLineEventConsumer` & `ActiveScriptEventConsumer`, DLL hooks (`AppInit_DLLs`, LSA, NetSh, Print Monitors, IFEO, `SilentProcessExit`), and Windows Services/Drivers with `WinVerifyTrust` + Catalog signature verification and safe remediation. |
| **Anti-Spyware & Virtual Memory Shield** | Full 128 TB x64 user-mode virtual address space scanner (`VirtualQueryEx` / `ReadProcessMemory`) detecting unbacked PE headers (`PROCESS_HOLLOWING`), `MAPPED_UNBACKED_PE`, non-JIT RWX shellcode (`UNBACKED_RWX_MEMORY`), and runtime module stomping (`MODIFIED_IMAGE_RWX`). Uses dynamic Authenticode-verified runtime detection (.NET CLR/CoreCLR, V8/Electron/CEF, Qt, JVM, GPU ICDs) to eliminate false positives on legitimate signed apps while keeping PE-injection detection active on all processes. |
| **Stealer & Honeypot Fortress** | Deploys SHA-256-verified decoy canary files and monitors browser DPAPI credential stores via `FileSystemWatcher` + Windows Restart Manager (`rstrtmgr.dll!RmGetList`) attribution, filtering system indexers/AV and failing closed (`UNKNOWN`) on ambiguous locks. |
| **Peripheral Security** | Monitors live webcam and microphone access via Windows `CapabilityAccessManager\ConsentStore`, enumerates newly attached USB HID keyboards (`BadUSB` heuristics), and provides opt-in zero-leak clipboard secret detection (API keys, private keys, mnemonics) with automated 30-second wipe. |
| **Forensic Incident Vault** | AES-256-GCM + DPAPI encrypted storage for incident metadata and opt-in visual/audio captures, linked in a tamper-evident HMAC-SHA256 hash chain with an external DPAPI-protected manifest anchor and auditable cryptographic tombstones. |
| **Local AI Security Analyst** | Strictly loopback **Ollama** integration (default `qwen3:8b` on `127.0.0.1:11434`) providing alert explanation, incident correlation, MITRE ATT&CK context, false-positive assessment, grounded timelines, investigation chat, and exportable Markdown reports — strictly read-only with prompt-injection & secret sanitization. |

---

## 🏗️ Architecture

```mermaid
flowchart LR
    subgraph UI["Frontend — React 19 + TypeScript + Vite (:5173 / :5050)"]
        Dash["Overview & Controls"]
        Tel["Processes • Network • Threat Map"]
        Def["Autoruns • Spyware • Stealer • Peripherals"]
        VaultUI["Forensic Vault & AI Analyst"]
    end

    subgraph API["Backend — .NET 10 ASP.NET Core (127.0.0.1:5050)"]
        Auth["LocalApiSecurityManager\nX-SysGuard-Token & WS Tickets"]
        Ctrl["REST Controllers & TelemetryWebSocketHub"]
        Bg["7 Hosted Background Monitors"]
        Native["Win32 Native Engines\nWinVerifyTrust • VirtualQueryEx • IP Helper\nSchedule.Service COM • Restart Manager"]
        AI["AiSecurityAnalystService\nSanitizer & Citation Validator"]
    end

    subgraph Local["Strictly Local Storage & Inference"]
        DB[("SQLite WAL DB\nC:\\ProgramData\\SysGuard\\sysguard.db")]
        Vault[("Encrypted Vault\nAES-256-GCM + DPAPI")]
        Ollama["Local Ollama\n127.0.0.1:11434 (qwen3:8b)"]
    end

    UI <-->|"HTTPS/HTTP + WS\nLoopback Only"| Auth
    Auth --> Ctrl
    Ctrl --> Native
    Bg --> Native
    Bg --> Ctrl
    Ctrl --> DB
    Ctrl --> Vault
    Ctrl --> AI
    AI <-->|"Loopback Only"| Ollama
```

---

## 🔒 Security & Privacy Model

- **Loopback-Only Binding & Local Auth:** Kestrel binds exclusively to `127.0.0.1:5050`. Every `/api/*` endpoint (including `GET`) enforces session token authentication (`X-SysGuard-Token`), and `/ws/telemetry` uses short-lived, single-use tickets minted via `POST /api/auth/ws-ticket`.
- **Opt-In Sensitive Sensors:** Screen snapshots, webcam frames, ambient microphone recordings, clipboard secret monitoring, and Discord webhook alerts are all **disabled (`false`) by default**. Active captures surface a visible indicator in the header, and ambient audio is strictly local and revocable mid-capture.
- **Zero-Autokill Heuristic Safety:** Virtual memory heuristics and process-name alerts never silently kill user processes without operator confirmation. Core Windows OS processes (`lsass`, `csrss`, `svchost`, Defender, etc.) and core Windows services (`EventLog`, `WinDefend`, `Tcpip`, `Schedule`, `RpcSs`, etc.) are safety-locked against accidental termination or deletion.
- **Read-Only Local AI Boundaries:** The AI Security Analyst cannot execute commands, kill processes, alter firewall rules, delete persistence entries, or fall back to external cloud LLMs. All deterministic EDR detectors operate independently even when Ollama is offline.
- **Encrypted Evidence at Rest:** Sensitive incident fields and forensic media are encrypted with **AES-256-GCM** using DPAPI-protected keys (`CurrentUser` scope), chained via monotonic `SequenceNumber` + HMAC-SHA256 signatures, and backed by auditable `TOMBSTONE` deletion records.

---

## 🚀 Quick Start

### Prerequisites
- **Windows 10 (19041+) / Windows 11 (x64)** or **Linux (`x64` / `arm64`, including WSL2)**
- **.NET 10 SDK** (`dotnet --version`)
- **Node.js 20+ & npm** (for frontend development/builds)
- *(Recommended)* On Windows, run as **Administrator** for WMI process traces, `SeDebugPrivilege`, and Firewall control. On Linux, run with `sudo` or via [deploy/sysguard.service](deploy/sysguard.service) (`CAP_SYS_PTRACE`, `CAP_NET_ADMIN`, `CAP_DAC_READ_SEARCH`, `CAP_KILL`).
- *(Optional — Local AI)* Install [Ollama](https://ollama.com/) and pull the default model:
  ```bash
  ollama pull qwen3:8b
  ```

### Development Mode (Hot-Reload UI + Live API)
Launch both the backend (`http://127.0.0.1:5050`) and Vite frontend (`http://localhost:5173`):
```powershell
# Windows
.\start-all.ps1
```
```bash
# Linux
./start-all.sh
```

### Production Self-Hosted Mode (Single Port, No Node.js Required at Runtime)
Build the frontend into the published backend's `wwwroot` and launch directly on `http://127.0.0.1:5050`:
```powershell
# Windows
cd frontend; npm install; npm run build; cd ..
dotnet publish backend\SysGuard.Backend.csproj -c Release -o backend\publish
Copy-Item -Recurse -Force frontend\dist\* backend\publish\wwwroot\
.\Run-SysGuard.ps1
```
```bash
# Linux (auto-detects linux-x64 / linux-arm64)
./run-sysguard.sh --build
```
Then open **`http://127.0.0.1:5050`** in your browser.

---

## 🧪 Automated Testing

All automated tests run against isolated temporary SQLite databases, synthetic payloads, or disposable benign native targets — making **zero destructive changes** to your host.

```powershell
# Full backend unit, security, reliability & live-Win32 test suite
dotnet test tests\SysGuard.Tests\SysGuard.Tests.csproj

# Targeted suites
dotnet test tests\SysGuard.Tests\SysGuard.Tests.csproj --filter "FullyQualifiedName~MemoryScanner"
dotnet test tests\SysGuard.Tests\SysGuard.Tests.csproj --filter "FullyQualifiedName~Persistence"
dotnet test tests\SysGuard.Tests\SysGuard.Tests.csproj --filter "FullyQualifiedName~Phase4"

# Frontend strict TypeScript check & production bundle
cd frontend
npm run build
```

Test coverage includes:
- **Live Win32 Virtual Memory Injection Verification (`MemoryScannerTests.cs`):** Spawns an isolated benign native process (`PING.EXE`) and verifies true-positive detection for `VirtualAllocEx` RWX shellcode, unbacked `MZ`+`PE\0\0` process hollowing, and `VirtualProtectEx` + Copy-on-Write module stomping — plus zero false positives on clean native targets.
- **Persistence & Remediation Safety (`PersistenceScannerTests.cs`, `Phase1SecurityRemediationTests.cs`):** Verifies quoted service paths, extensionless SCM paths, native `Schedule.Service` COM task enumeration, core OS service protection, and WQL/path-traversal rejection.
- **Forensic Privacy, Vault Integrity & AI Hardening (`Phase2ForensicPrivacyTests.cs`, `Phase3ReliabilityTests.cs`, `Phase4AiAnalystTests.cs`, `Phase4SecurityHardeningTests.cs`):** Verifies AES-256-GCM encryption, hash-chain tamper detection, prompt-injection neutralization, secret redaction, and API/WebSocket auth boundaries.

---

## 📁 Repository Structure

```text
monitor/
├── backend/                     # .NET 10 ASP.NET Core Web API & Hosted Services (:5050)
│   ├── Controllers/             # AiAnalyst, Events, Network, Persistence, PersonalDefense, Processes, Settings, Spyware, ThreatDefense, Vault
│   ├── Data/                    # SysGuardDbContext & SQLite entities (C:\ProgramData\SysGuard\sysguard.db)
│   ├── Services/
│   │   ├── Ai/                  # OllamaInferenceProvider, AiSecurityAnalystService, AiTelemetrySanitizer, AiResponseValidator
│   │   ├── Background/          # ProcessMonitor, NetworkMonitor, SpywareDetector, PersistenceMonitor, RansomwareCanary, PeripheralSecurity, StealerProtection
│   │   ├── Forensics/           # EvidenceEncryptionService, VaultStorageManager, ScreenCapture, WebcamCapture, AudioRecording, DiscordAlertDispatcher
│   │   ├── Native/              # Cross-platform PlatformPaths, Win32* engines, LolBinInspector & Linux/* (/proc, nftables, ELF/dpkg, systemd, evdev)
│   │   ├── Network/             # GeoIpService (bounded positive & negative TTL caches)
│   │   ├── Security/            # LocalApiSecurityManager (session tokens, loopback UID/SID peer auth & single-use WS tickets)
│   │   └── WebSockets/          # TelemetryWebSocketHub (/ws/telemetry)
│   ├── Program.cs               # Loopback Kestrel host, auth middleware, WAL SQLite, static UI serving
│   ├── app.manifest             # Windows UAC requestedExecutionLevel: asInvoker
│   └── SysGuard.Backend.csproj  # net10.0 (cross-platform Windows + Linux x64/arm64)
├── deploy/
│   └── sysguard.service         # Hardened Linux systemd unit with least-privilege capabilities
├── frontend/                    # React 19 + TypeScript + Vite + Tailwind CSS
│   ├── public/                  # ifx-logo.svg, favicon.svg
│   └── src/
│       ├── components/          # ai, common, dashboard, map, network, peripherals, persistence, processes, spyware, stealer, vault
│       ├── context/             # ThemeContext (Rose-Pink Light / Obsidian-Plum Dark)
│       ├── hooks/               # useTelemetryWs (single-use ticket auth & reconnect)
│       ├── services/            # api.ts (Axios client with token bootstrap & 401 retry)
│       └── types/               # TypeScript DTO contracts
├── tests/SysGuard.Tests/        # xUnit automated unit, integration, security, Linux platform & benchmark tests
├── docs/                        # Phase 1–4 security remediation, privacy, reliability & AI architecture reports
├── scripts/                     # Benchmark-Qwen3-Ollama.ps1
├── start-all.ps1 / start-all.sh # Development launchers (backend :5050 + Vite :5173)
├── Run-SysGuard.ps1             # Windows production self-hosted launcher
├── run-sysguard.sh              # Linux production self-hosted builder & launcher
└── Start-SysGuard-Expo.bat      # Production self-hosted Windows batch launcher
```

> **Note on Internal Identifiers:** To preserve compatibility with existing local SQLite databases, encrypted forensic vaults, and test suites, internal C# namespaces (`SysGuard.Backend`), auth headers (`X-SysGuard-Token`), and the protected local data directory (`C:\ProgramData\SysGuard`) retain their original technical names under the **IFX** brand.

---

## ⚠️ User-Mode Boundaries

IFX is intentionally a **user-mode Windows application** (`asInvoker`) — it does not install kernel drivers or covert global hooks:

1. **No Kernel ETW / Driver Telemetry:** Process monitoring relies on WMI traces + `350ms` polling; extremely short-lived processes without WMI elevation may complete between polls.
2. **Global Keylogger & Screen-Capture APIs:** Windows does not expose other processes' `WH_KEYBOARD_LL` hooks, Raw Input sinks, or DXGI/BitBlt screen-capture calls to user-mode APIs. Anti-Spyware Shield explicitly documents this boundary and focuses on remote-admin heuristics, suspicious Temp executions, and virtual memory inspection.
3. **BadUSB Live Keystroke Timing:** Live BadUSB defense monitors USB HID device enumeration and VID/PID heuristics without installing a covert system-wide keyboard hook.
4. **Silent Read-Only Credential Copies:** User-mode `FileSystemWatcher` + Windows Restart Manager catches writes, modifications, and active file locks; silent read-only copies require a kernel minifilter driver.
5. **Same-User Privilege Boundary:** Local DPAPI keys (`CurrentUser` scope), `session.token`, and local HMAC anchors protect against passive tampering and cross-origin/remote abuse, but cannot isolate against malware already executing with identical user or `SYSTEM` privileges.
