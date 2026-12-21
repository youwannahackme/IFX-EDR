# SysGuard EDR — Complete System Reverse-Engineering & External Technical Handoff Audit

**Document Purpose:** Self-contained, evidence-based technical handoff enabling an external reviewer (including ChatGPT) to understand the complete actual implementation of **SysGuard EDR** without repeatedly requesting individual source files.  
**Audit Mode:** Strict **READ-ONLY** source-code reverse-engineering audit. Zero source files, configs, databases, permissions, or Windows states were modified.  
**Audit Scope:** `c:\Users\whoami_404\Desktop\monitor\` (`96` files fully inspected + `1` static GeoJSON dataset partially inspected; `16` non-logic assets/lockfiles/logs and compiled outputs `bin/`, `obj/`, `node_modules/`, `publish/`, `dist/` excluded).  
**Source of Truth Rule:** Actual source code overrides `README.md`, comments, and UI labels wherever they conflict. All discrepancies are documented explicitly.  
**Live Test Execution in This Audit:** `NOT RUN` (read-only audit; pre-existing TRX results from `2026-12-01` are cited separately in Section 17).  
**Repository VCS Status:** Plain workspace directory (`Has .git: False`; no Git metadata or commit history present).

---

## 1. Executive Summary

**SysGuard EDR** is a local-first Windows Endpoint Detection and Response (EDR) desktop/web prototype written in **C# / .NET 10 (`net10.0-windows`, `x64`)** and **React 19.3.1 / TypeScript / Vite 8 / Tailwind CSS 3.4**. It runs as a single self-hosted ASP.NET Core Kestrel server bound strictly to `http://127.0.0.1:5050` that serves both the REST/WebSocket API and the compiled React Single-Page Application (SPA) from `wwwroot/`, storing incidents, settings, firewall rule records, whitelisted SHA-256 hashes, and audit events in a local SQLite database at `C:\ProgramData\SysGuard\sysguard.db`.

### What Actually Works Today
- **Process Monitoring & LOLBin Detection:** WMI `Win32_ProcessStartTrace` / `Win32_ProcessStopTrace` (with a `350ms` `Process.GetProcesses()` polling fallback when un-elevated), Authenticode signature verification (`WinVerifyTrust` embedded + Windows catalog `.cat` verification), SHA-256 hashing, and deterministic LOLBin command-line inspection (`powershell`, `mshta`, `certutil`, `rundll32`, `bitsadmin`, `regsvr32`, `wscript`/`cscript`).
- **Active Enforcement & Operational Modes:** `MonitorOnly`, `Protected` (default), and `Strict` modes controlling process suspension/termination (`NtSuspendProcess`, `TerminateProcess`) with critical-process guards (`Win32TrustedBaseline`) and `RevalidateProcess` PID-reuse checks (subject to confirmed bypasses noted below).
- **Persistence Auditing & Removal:** Scans 5 persistence categories (Registry Run/Winlogon, Startup Folders, Scheduled Tasks via `schtasks.exe`, WMI `CommandLineEventConsumer`, and DLL/Service/IFEO/LSA/NetSh/PrintMonitor extensions), verifies primary + secondary payloads for Microsoft-signed LOLBin hosts, caches results for 60s, and supports deletion with JSON request snapshots.
- **Network Telemetry & Firewall Control:** Enumerates active IPv4 TCP/UDP sockets (`iphlpapi.dll`), reads the Windows DNS resolver cache (`dnsapi.dll`), maps remote IPs via `http://ip-api.com/batch` (with a 60s offline fallback circuit breaker), closes TCP connections via `SetTcpEntry`, and adds/removes Windows Firewall rules via `netsh.exe`.
- **Ransomware Canary & Infostealer Traps:** Deploys SHA-256-tracked decoy files in `Documents`, `Desktop`, and `Pictures` (`FileSystemWatcher` + `RestartManager` attribution + periodic reconciliation) and monitors Chromium/Firefox credential files (`Login Data`, `Local State`, `Web Data`, `Cookies`, `logins.json`, `key4.db`).
- **Forensic Evidence Vault & Tamper-Evident Chain:** Captures desktop screenshots (`System.Drawing`), webcam frames (`OpenCvSharp4`), and microphone WAV audio (`NAudio`), stores them under `C:\ProgramData\SysGuard\Vault\`, signs each SQLite `IncidentRecord` with a DPAPI-protected HMAC-SHA256 monotonic hash chain, and writes an externally signed `chain_anchor.manifest` checkpoint to detect trailing deletion and DB rollback.
- **Local API & WebSocket Hardening:** 256-bit cryptographically random per-session bearer token (`X-SysGuard-Token` / `?token=`) persisted to a DACL-hardened `session.token` file, localhost-only Kestrel binding, strict `Origin`/`Sec-Fetch-Site` checks on `/api/auth/token`, and real-time WebSocket push telemetry (`/ws/telemetry`).

### Major Confirmed Gaps, Defects & Documentation Mismatches
1. **Zero AI/ML/LLM Capabilities Today:** Every detection engine in the codebase is 100% deterministic (string/regex rules, Shannon entropy, VID/PID lookup tables, timing thresholds, file/hash checks).
2. **Dead / Unwired Detectors:**
   - `Microsoft.Diagnostics.Tracing.TraceEvent` (`4.0.0`) is referenced in `SysGuard.Backend.csproj`, and `Program.cs`/`README.md` reference ETW, yet **zero ETW code exists** in the entire repository.
   - `Win32HookApi.ScanRawInputKeyloggers` calls `GetRegisteredRawInputDevices`, which per Win32 spec only returns registrations for the **calling process itself**, making external keylogger detection permanently return 0 results. Neither `WH_KEYBOARD_LL` nor DXGI/GDI `BitBlt` detection exists despite `README.md` claims.
   - `Win32PeripheralApi.RecordKeystrokeSample(DateTime)` is implemented and unit-tested, but **never invoked at runtime** (no live keyboard hook or Raw Input loop feeds keystrokes into it).
3. **High-Severity Security & Safety Defects:**
   - **Command-line / WQL Injection & Arbitrary Deletion:** Unsanitized interpolation in `Win32FirewallApi` (`netsh.exe`), `Win32PersistenceApi.DeleteScheduledTask` (`schtasks.exe`), and `Win32PersistenceApi.DeleteWmiConsumer` (WQL); unvalidated path deletion in `DeleteStartupFile` and `DeleteRegistryValue`.
   - **OperationalMode & Safety Bypass:** `StealerProtectionService` and `SpywareDetectorService` ignore `ProcessMonitorService.CurrentMode` and `RevalidateProcess`, unconditionally suspending/killing processes even in `MonitorOnly` mode.
   - **Unauthenticated GET Endpoints:** Auth middleware (`Program.cs:160`) exempts all `GET`/`HEAD`/`OPTIONS` requests, exposing Vault screenshots/audio, running processes, and `/api/settings` (including `DiscordWebhookUrl`) to any local process without `X-SysGuard-Token`.
   - **Weak Vault Directory ACLs & Plaintext Evidence:** `Win32SecurityApi.SecureVaultDirectory` never disables ACL inheritance (`SetAccessRuleProtection`), leaving `C:\ProgramData` `BUILTIN\Users` Read access intact over unencrypted PNG/JPG/WAV files and `sysguard.db`.
   - **Unmanaged Memory Leak:** `Win32DnsApi.GetActiveDnsCache` calls `DnsGetCacheDataTable` without ever calling `DnsFree`, leaking unmanaged memory on every 6s poll.
   - **External Data Transmission:** `GeoIpService` sends every external TCP peer IP in **plaintext HTTP** to `http://ip-api.com/batch`, and `DiscordAlertDispatcher` POSTs screenshots, webcam photos, and full command lines to an unvalidated `DiscordWebhookUrl`.
   - **Write-Only Audit Table:** `SecurityEvents` has 13 write call sites, 0 read endpoints, and 0 pruning/retention logic.
   - **Frontend/Backend Mismatches & Decorative UI:** Broken "Block Domain" action (sends hostname to IP `netsh` rule), 6 dead `api.ts` wrappers, stale auth tokens after backend restart, duplicate WebSocket bug under React StrictMode, WebSocket payload field mismatches, fake fallback map nodes when filtered connections = 0, and synthetic waveform/sparkline charts.

---

## 2. Actual Product Definition

### What SysGuard EDR Actually Is (Code-Verified)
SysGuard EDR is a **single-host, user-space Windows monitoring, threat-containment, and local forensic capture workstation application** built for an academic/expo demonstration of endpoint security concepts. It runs as a standard Windows executable (`asInvoker` manifest; optionally elevated via `Run-SysGuard.ps1` / `Start-SysGuard-Expo.bat`) hosting an embedded ASP.NET Core web backend (`127.0.0.1:5050`) and a dark/light React operational console opened in a local browser.

### What SysGuard EDR Is NOT
- **Not a kernel-mode EDR:** There is no minifilter driver (`FltMgr`), no kernel callbacks (`PsSetCreateProcessNotifyRoutineEx`, `ObRegisterCallbacks`), no PPL (Protected Process Light) service, and no ETW kernel provider subscription.
- **Not an enterprise fleet/cloud-managed EDR:** There is no multi-tenant backend, central SIEM/SOAR collector, cloud agent enrollment, RBAC/multi-user authentication, or remote command-and-control console.
- **Not an AI-driven security platform:** There are zero ML models, LLM prompts, anomaly-scoring embeddings, or cloud AI integrations in the existing codebase.
- **Not strictly air-gapped by default:** While core scanning runs locally, `GeoIpService` actively queries `http://ip-api.com` in plaintext HTTP whenever online, and `DiscordAlertDispatcher` optionally uploads forensic images and command lines to Discord webhooks.

### Documentation vs. Code Reality Summary
| Claim in `README.md` / Console / UI | Actual Source-Code Reality |
|---|---|
| `app.manifest` requests `requireAdministrator` | `backend/app.manifest:10` sets `<requestedExecutionLevel level="asInvoker" uiAccess="false" />`. Elevation is requested externally by `Run-SysGuard.ps1` / `Start-SysGuard-Expo.bat`. |
| Frontend uses React 18 | `frontend/package.json:16` uses `react: ^19.3.1`, `vite: ^8.3.6`, `typescript: ~7.0.2`. |
| ETW Process & Threat Monitoring active | `Microsoft.Diagnostics.Tracing.TraceEvent 4.0.0` is installed in `.csproj` but **never imported or called anywhere**. Uses WMI + 350ms `Process.GetProcesses()` fallback. |
| `WH_KEYBOARD_LL` & Raw Input keylogger detection | No `WH_KEYBOARD_LL` hook exists; `GetRegisteredRawInputDevices` only inspects SysGuard's own process. |
| DXGI / GDI `BitBlt` screen scraping detection | Does not exist. `ScanScreenCaptureProcesses` only matches 26 hardcoded RAT names and unknown EXEs in `%TEMP%`/`%APPDATA%`. |
| BadUSB live keystroke burst detection (`<18ms`) | `RecordKeystrokeSample` algorithm exists and is unit-tested, but no runtime keyboard hook calls it. Live detection is VID/PID enumeration only. |
| Evidence Vault DACL restricted to `SYSTEM` + `Administrators` | `Win32SecurityApi.SecureVaultDirectory` also grants `FullControl` to the current user AND fails to disable inheritance from `C:\ProgramData`. |

---

## 3. Full Repository Architecture

### Exact Directory Tree (Excluding Compiled/Installed Artifacts `bin/`, `obj/`, `node_modules/`, `publish/`, `dist/`)

```text
monitor/
├── .vscode/
│   └── settings.json                        # [Uninspected IDE settings]
├── README.md                                # Project overview (contains several outdated claims)
├── run.log                                  # [Uninspected 62.7 KB prior execution log]
├── Start-SysGuard-Expo.bat                  # Production self-hosted Expo launcher (UAC -> Run-SysGuard.ps1)
├── Run-SysGuard.ps1                         # PowerShell production runner (builds/publishes & opens :5050)
├── start-all.ps1                            # Dev launcher (spawns run-backend.bat + run-frontend.bat)
├── run-backend.bat                          # Dev backend runner (dotnet run in backend/)
├── run-frontend.bat                         # Dev frontend runner (npm run dev in frontend/)
├── backend/
│   ├── Program.cs                           # DI, Kestrel :5050, SQLite WAL, auth/CORS/WS/SPA middleware
│   ├── SysGuard.Backend.csproj              # .NET 10 Windows x64 project & NuGet references
│   ├── SysGuard.Backend.http                # [Uninspected 145 B HTTP scratch file]
│   ├── app.manifest                         # Windows UAC manifest (asInvoker)
│   ├── appsettings.json                     # Base logging & AllowedHosts config
│   ├── appsettings.Development.json         # Dev logging config
│   ├── Properties/
│   │   └── launchSettings.json              # Dev launch profile (http://localhost:5050)
│   ├── Controllers/                         # 8 ASP.NET Core API controllers
│   │   ├── NetworkController.cs             # Sockets, DNS cache, firewall block/unblock, GeoIP, kill socket
│   │   ├── PersistenceController.cs         # Persistence audit, item verify, delete entry
│   │   ├── PersonalDefenseController.cs     # Canary, Stealer traps, BadUSB/Webcam/Mic/Clipboard, lock PC
│   │   ├── ProcessesController.cs           # Running processes, suspend/resume/kill, whitelist, LOLBin test
│   │   ├── SettingsController.cs            # Operational mode, forensic toggles, Discord webhook, test alert
│   │   ├── SpywareController.cs             # Spyware/memory status, manual scan, terminate/suspend, test
│   │   ├── ThreatDefenseController.cs       # Active threat summary, quarantine/kill/whitelist actions
│   │   └── VaultController.cs               # Incidents CRUD, media streaming, HMAC chain & anchor verification
│   ├── Data/
│   │   ├── SysGuardDbContext.cs             # EF Core SQLite context (5 DbSets, indexes)
│   │   └── Entities/                        # 5 database entity classes
│   │       ├── FirewallRuleRecord.cs
│   │       ├── IncidentRecord.cs
│   │       ├── ProcessWhitelistRecord.cs
│   │       ├── SecurityEventRecord.cs
│   │       └── SettingRecord.cs
│   └── Services/
│       ├── Background/                      # 7 IHostedService / BackgroundService workers
│       │   ├── NetworkMonitorService.cs     # 4s IPv4 socket telemetry broadcast
│       │   ├── PeripheralSecurityService.cs # 1.5s HID/Webcam/Mic/Clipboard monitor & auto-clear
│       │   ├── PersistenceMonitorService.cs # 15s persistence baseline diff & alerting
│       │   ├── ProcessMonitorService.cs     # WMI/polling process monitor, LOLBin, UAC forensic capture
│       │   ├── RansomwareCanaryService.cs   # Honey-file deployment, FileSystemWatcher, SHA-256 reconciliation
│       │   ├── SpywareDetectorService.cs    # 12s memory/keylogger/screen scan & auto-remediation
│       │   └── StealerProtectionService.cs  # Browser credential file traps & auto-remediation
│       ├── Forensics/                       # 5 evidence & alerting services
│       │   ├── AudioRecordingService.cs     # NAudio 10s WAV capture
│       │   ├── DiscordAlertDispatcher.cs    # Multipart Discord webhook notifier
│       │   ├── ScreenCaptureService.cs      # GDI+ full-desktop PNG snapshot
│       │   ├── VaultStorageManager.cs       # Vault directory, DPAPI HMAC key, signed chain anchor
│       │   └── WebcamCaptureService.cs      # OpenCvSharp4 camera frame JPEG capture
│       ├── Native/                          # 14 Windows P/Invoke, WMI, Registry, CLI & rule modules
│       │   ├── LolBinInspector.cs
│       │   ├── Win32DaclApi.cs
│       │   ├── Win32DnsApi.cs
│       │   ├── Win32FirewallApi.cs
│       │   ├── Win32HookApi.cs
│       │   ├── Win32MemoryScannerApi.cs
│       │   ├── Win32NetworkApi.cs
│       │   ├── Win32PeripheralApi.cs
│       │   ├── Win32PersistenceApi.cs
│       │   ├── Win32ProcessApi.cs
│       │   ├── Win32RestartManagerApi.cs
│       │   ├── Win32SecurityApi.cs
│       │   ├── Win32SignatureApi.cs
│       │   └── Win32TrustedBaseline.cs
│       ├── Network/
│       │   └── GeoIpService.cs              # ip-api.com HTTP batch/host lookup + 60s circuit breaker
│       ├── Security/
│       │   └── LocalApiSecurityManager.cs   # 256-bit session token, DACL-hardened session.token file
│       └── WebSockets/
│           ├── TelemetryMessage.cs          # WebSocket JSON envelope
│           └── TelemetryWebSocketHub.cs     # ConcurrentDictionary socket registry & broadcaster
├── frontend/
│   ├── index.html                           # SPA entry (<title>frontend</title>)
│   ├── package.json                         # React 19.3.1, Vite 8.3.6, Tailwind 3.4.19, Axios, Recharts
│   ├── vite.config.ts                       # Dev server :5173 proxy (/api, /ws -> 127.0.0.1:5050)
│   ├── tailwind.config.js                   # Dark class mode + custom cyber color tokens
│   ├── postcss.config.js                    # Tailwind + Autoprefixer
│   ├── package-lock.json, tsconfig*.json, .gitignore, .oxlintrc.json, README.md, public/*, src/assets/* [Uninspected]
│   └── src/
│       ├── main.tsx                         # StrictMode + ThemeProvider + App
│       ├── index.css, App.css               # Tailwind directives + unused Vite starter CSS
│       ├── App.tsx                          # Root tab router, polling, WS dispatch, global modals/toasts
│       ├── context/ThemeContext.tsx         # Light/dark toggle persisted to localStorage
│       ├── hooks/useTelemetryWs.ts          # Authenticated WebSocket hook + 3s reconnect
│       ├── services/api.ts                  # Axios client, token bootstrap, 37 API calls + 2 media URLs
│       ├── types/index.ts                   # Shared TypeScript interfaces
│       └── components/                      # 16 React TSX components + 1 GeoJSON dataset
│           ├── common/      (Header, LightboxModal, Sidebar, TestingLabModal, ThreatWarningModal)
│           ├── dashboard/   (OverviewView)
│           ├── map/         (GlobalMapView, worldGeoData.ts)
│           ├── network/     (NetworkView)
│           ├── peripherals/ (PeripheralsView)
│           ├── persistence/ (PersistenceView)
│           ├── processes/   (ProcessesView)
│           ├── spyware/     (SpywareView)
│           ├── stealer/     (StealerTrapsView)
│           └── vault/       (AudioPlayer, SettingsModal, VaultView)
└── tests/SysGuard.Tests/
    ├── SysGuard.Tests.csproj                # xUnit 2.9.3 + coverlet.collector targeting net10.0-windows x64
    ├── ApiSecurityTests.cs                  # 6 methods / 9 cases
    ├── BenchmarkTests.cs                    # 3 methods / 3 cases
    ├── EvidenceVaultTests.cs                # 13 methods / 13 cases
    ├── LolBinInspectorTests.cs              # 8 methods / 12 cases
    ├── PeripheralSecurityTests.cs           # 9 methods / 21 cases
    ├── ProcessSafetyTests.cs                # 4 methods / 16 cases
    ├── RansomwareCanaryTests.cs             # 11 methods / 18 cases
    ├── SignatureVerificationTests.cs        # 8 methods / 9 cases
    └── TestResults/
        ├── SysGuard_UnitTests.trx           # Pre-existing TRX (2026-12-01: 98/98 Passed)
        └── SysGuard_Benchmarks.trx          # Pre-existing TRX (2026-12-01: 3/3 Passed)
```

---

## 4. Complete Technology Stack

### Backend Stack (`backend/SysGuard.Backend.csproj`)
- **Runtime / SDK:** `.NET 10` (`net10.0-windows`, `PlatformTarget=x64`, `Nullable=enable`, `ImplicitUsings=enable`).
- **GC Tuning:** `ServerGarbageCollection=false`, `ConcurrentGarbageCollection=true` (workstation GC chosen to curb RAM footprint).
- **Web Host:** ASP.NET Core Kestrel bound to `http://127.0.0.1:5050` with native ASP.NET Core WebSockets (`KeepAliveInterval = 30s`).
- **NuGet Packages & Actual Usage:**
  | Package | Version | Actually Used? | Purpose / Evidence |
  |---|---|---|---|
  | `Microsoft.EntityFrameworkCore.Sqlite` | `10.0.14` | **Yes** | SQLite persistence (`SysGuardDbContext`) |
  | `System.Security.Cryptography.ProtectedData` | `10.0.1` | **Yes** | Windows DPAPI (`CurrentUser`) for HMAC key |
  | `System.Management` | `10.0.14` | **Yes** | WMI process traces, command-line fallback, WMI persistence |
  | `System.Drawing.Common` | `10.0.14` | **Yes** | GDI+ desktop screenshot (`ScreenCaptureService`) + placeholder JPEG (`WebcamCaptureService`) |
  | `OpenCvSharp4` + `OpenCvSharp4.runtime.win` | `4.13.0.20260302` | **Yes** | Webcam frame capture (`VideoCapture(0)`) |
  | `NAudio` | `3.3.0` | **Yes** | Microphone 10s WAV capture (`WaveInEvent`, `WaveFileWriter`) |
  | `Microsoft.AspNetCore.OpenApi` | `10.0.11` | **NO (Unused)** | Neither `AddOpenApi()` nor `MapOpenApi()` is called in `Program.cs` |
  | `Microsoft.Diagnostics.Tracing.TraceEvent` | `4.0.0` | **NO (Unused)** | Zero `using` or symbol references anywhere in `backend/` |

### Frontend Stack (`frontend/package.json`)
- **Core:** `react ^19.3.1`, `react-dom ^19.3.1`, `typescript ~7.0.2`, `vite ^8.3.6`, `@vitejs/plugin-react ^6.0.1`.
- **Styling:** `tailwindcss ^3.4.19`, `postcss ^8.5.8`, `autoprefixer ^10.4.27`, `clsx ^2.1.1` (**unused**). Note: Several components emit Tailwind v4 utility classes (`shadow-xs`, `shadow-2xs`, `backdrop-blur-xs`, `py-0.2`) and `tailwindcss-animate` classes (`animate-in`, `fade-in`) that are **not installed/defined** in Tailwind 3.4.19 and silently render as no-ops.
- **Networking & Visualization:** `axios ^1.21.0`, `recharts ^3.10.1`, `lucide-react ^1.70.0`, HTML5 2D Canvas (`GlobalMapView`, `AudioPlayer`).
- **Linting:** `oxlint ^1.57.0` (configured in `.oxlintrc.json`).

### Test Stack (`tests/SysGuard.Tests/SysGuard.Tests.csproj`)
- `xunit 2.9.3`, `xunit.runner.visualstudio 3.1.4`, `Microsoft.NET.Test.Sdk 17.14.1`, `coverlet.collector 6.0.4`. No HTTP `WebApplicationFactory`, no Moq/NSubstitute, and no frontend test runner (Vitest/Playwright/Jest absent).

---

## 5. Backend Architecture

### Application Entry Point & Startup Sequence (`backend/Program.cs`, 316 lines)
1. **Self-Protection & Privilege Escalation (L24–27):**
   - Calls `Win32DaclApi.ProtectCurrentProcess()` to deny `PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME | PROCESS_VM_WRITE` to `Everyone`.
   - Calls `Win32SecurityApi.EnableSeDebugPrivilege()` (note: returns `true` even on `ERROR_NOT_ALL_ASSIGNED`, see Section 21).
   - Calls `Win32SecurityApi.SecureVaultDirectory()` on `C:\ProgramData\SysGuard\Vault\`.
2. **Kestrel Binding & Service Registration (L29–80):**
   - Explicitly calls `builder.WebHost.UseUrls("http://127.0.0.1:5050")` (loopback IPv4 only).
   - Registers SQLite `SysGuardDbContext` (`Data Source=C:\ProgramData\SysGuard\sysguard.db;Cache=Shared`).
   - Registers **Singletons:** `TelemetryWebSocketHub`, `VaultStorageManager`, `ScreenCaptureService`, `WebcamCaptureService`, `AudioRecordingService`, `DiscordAlertDispatcher`, `GeoIpService`, `LocalApiSecurityManager`.
   - Registers **7 Background Services** via `AddSingleton<T>()` + `AddHostedService(sp => sp.GetRequiredService<T>())` (so controllers can inject the same singleton instances!):
     1. `ProcessMonitorService`
     2. `NetworkMonitorService`
     3. `SpywareDetectorService`
     4. `PersistenceMonitorService`
     5. `RansomwareCanaryService`
     6. `StealerProtectionService`
     7. `PeripheralSecurityService`
   - Configures CORS policy `"AllowFrontend"` restricting origins to `http://localhost:5173`, `http://127.0.0.1:5173`, `http://localhost:5050`, `http://127.0.0.1:5050` with `.AllowAnyMethod().AllowAnyHeader().AllowCredentials()`.
3. **Database Initialization & Ad-Hoc Schema Sync (L82–120):**
   - Runs `db.Database.EnsureCreated()`.
   - Executes PRAGMAs: `journal_mode=WAL;`, `synchronous=NORMAL;`, `cache_size=-2000;`, `temp_store=MEMORY;`.
   - Executes raw `ALTER TABLE Incidents ADD COLUMN ...` inside try/catch blocks for `PreviousHash`, `SequenceNumber`, `ProcessPath`, `CommandLine`, `ParentProcessName`, `Sha256Hash`, `SignatureStatus`, `EvidenceIntegrityHash`, `AudioPath` (no EF Migrations table).
   - Loads `OperationalMode` from `Settings` table (`Protected` default) into `ProcessMonitorService.CurrentMode`.
4. **HTTP Pipeline & Middleware Ordering (`Program.cs`, L123–254):**
   1. `app.UseCors("AllowFrontend")`
   2. **SPA Static File Discovery (L128–146):** Searches `AppContext.BaseDirectory/wwwroot`, `Directory.GetCurrentDirectory()/wwwroot`, and `../frontend/dist`. If found, configures `UseDefaultFiles` and `UseStaticFiles` with `PhysicalFileProvider`.
   3. **Custom Local API Auth Middleware (L149–188):**
      - Intercepts `/api/*` paths.
      - Allows `/api/auth/token` through.
      - **EXEMPTS all `GET`, `HEAD`, and `OPTIONS` methods** (L160).
      - Requires `X-SysGuard-Token` header on all state-mutating methods (`POST`, `PUT`, `DELETE`, `PATCH`), validated via `LocalApiSecurityManager.ValidateToken(token)` (constant-time `CryptographicOperations.FixedTimeEquals`). Returns HTTP `401 Unauthorized` on failure.
   4. `app.UseWebSockets(KeepAliveInterval = 30s)`
   5. **Minimal Endpoints:**
      - `GET /api/auth/token` (L193–220): Enforces `Sec-Fetch-Site` (`same-origin`/`none`/absent) and `Origin` allowlist (`localhost`/`127.0.0.1` on `:5050`/`:5173`), sets `Cache-Control: no-store, no-cache`, returns `{ token, mode: "local-authenticated" }`.
      - `POST /api/shutdown` (L223–230): Authenticated via middleware; responds `{ status: "Shutting down SysGuard EDR cleanly..." }` and triggers `lifetime.StopApplication()` after a 500ms background delay.
      - `GET /ws/telemetry` (L233–251): Validates `?token=` query string (or `X-SysGuard-Token` header) via `LocalApiSecurityManager.ValidateToken`; rejects invalid tokens with `401 Unauthorized`; upgrades valid requests to WebSocket and hands off to `TelemetryWebSocketHub.HandleConnectionAsync`.
   6. `app.MapControllers()`
   7. `app.MapFallbackToFile("index.html", ...)` (when `wwwrootPath != null`).

---

## 6. All Controllers and API Endpoints

SysGuard exposes **42 HTTP/WebSocket endpoints** across **8 controllers** (`39` actions) plus **3 minimal endpoints** in `Program.cs` (and SPA fallback).

> **Auth Column Legend:**
> - **Exempt (`GET`)**: Middleware skips `X-SysGuard-Token` check — accessible by any local process on `127.0.0.1:5050`.
> - **Token Required**: Requires `X-SysGuard-Token` header (`401` otherwise).
> - **Origin/Fetch Guarded**: Checked by `Origin`/`Sec-Fetch-Site` in `/api/auth/token`.
> - **WS Query/Header Token**: Checked in `/ws/telemetry`.

### Minimal Endpoints (`backend/Program.cs`)
| Method | Route | Auth | Behavior / Return Shape |
|---|---|---|---|
| `GET` | `/api/auth/token` | Origin/Fetch Guarded | Returns active 64-hex-char session token `{ token, mode }` with `Cache-Control: no-store`. |
| `POST` | `/api/shutdown` | Token Required | Initiates graceful `IHostApplicationLifetime.StopApplication()` after 500ms. |
| `GET` | `/ws/telemetry` | WS Query/Header Token | Upgrades to WebSocket telemetry stream managed by `TelemetryWebSocketHub`. |

### 1. `ProcessesController` (`backend/Controllers/ProcessesController.cs`, route `/api/processes`)
| Method | Route | Auth | Request / Query | Response / Side Effects |
|---|---|---|---|---|
| `GET` | `/api/processes` | Exempt (`GET`) | — | Live process list (PID, PPID, Name, Path, CmdLine, IsElevated, ElevationStatus, SignatureStatus, Signer, Sha256, IsWhitelisted, MemoryMB, IsCritical, LolBinRisk) + summary counts. |
| `POST` | `/api/processes/{pid}/suspend` | Token Required | — | Refuses `pid <= 4`, own PID, or critical OS processes (`Win32TrustedBaseline`); calls `Win32ProcessApi.SuspendProcess(pid)`; logs `SecurityEvent`. |
| `POST` | `/api/processes/{pid}/resume` | Token Required | — | Calls `Win32ProcessApi.ResumeProcess(pid)`. |
| `POST` | `/api/processes/{pid}/kill` | Token Required | — | Calls `Win32ProcessApi.SafeKillProcess` (revalidates name & creation time); logs `SecurityEvent`. |
| `POST` | `/api/processes/whitelist` | Token Required | `{ filePath, processName, sha256Hash }` | Inserts SHA-256 into `WhitelistedHashes` table (computes hash if omitted). |
| `DELETE` | `/api/processes/whitelist/{hash}` | Token Required | — | Removes hash from `WhitelistedHashes`. |
| `POST` | `/api/processes/lolbin/inspect` | Token Required | `{ processName, filePath, commandLine, parentName }` | Runs `LolBinInspector.Inspect` and returns finding or `{ isThreat: false }` (**not wrapped in `api.ts`**). |

### 2. `NetworkController` (`backend/Controllers/NetworkController.cs`, route `/api/network`)
| Method | Route | Auth | Request / Query | Response / Side Effects |
|---|---|---|---|---|
| `GET` | `/api/network/connections` | Exempt (`GET`) | — | IPv4 TCP/UDP connections enriched via `GeoIpService.EnrichConnectionsAsync` + `HostLocationInfo`. |
| `GET` | `/api/network/dns-cache` | Exempt (`GET`) | — | Windows DNS cache entries via `Win32DnsApi.GetActiveDnsCache()` with DGA/TLD/DynDNS classification. |
| `GET` | `/api/network/firewall-rules` | Exempt (`GET`) | — | Lists `FirewallRules` table ordered by `CreatedAt DESC`. |
| `POST` | `/api/network/block` | Token Required | `{ targetType: "IP"\|"APP", targetValue, reason }` | Calls `Win32FirewallApi.BlockRemoteIp` or `BlockExecutable`; inserts `FirewallRuleRecord` + `SecurityEvent`; broadcasts `FIREWALL_ACTION`. |
| `DELETE` | `/api/network/firewall-rules/{id}` | Token Required | — | Calls `Win32FirewallApi.RemoveRule(rule.RuleName)` and deletes DB row. |
| `POST` | `/api/network/connections/close` | Token Required | `{ localEndpoint, remoteEndpoint }` | Calls `Win32NetworkApi.CloseTcpConnection` (`SetTcpEntry(DELETE_TCB)`) (**dead wrapper in frontend**). |

### 3. `PersistenceController` (`backend/Controllers/PersistenceController.cs`, route `/api/persistence`)
| Method | Route | Auth | Request / Query | Response / Side Effects |
|---|---|---|---|---|
| `GET` | `/api/persistence` | Exempt (`GET`) | `?includeAllTasks=false&forceRefresh=false` | Returns `Win32PersistenceApi.GetAllPersistenceItems` + category/risk summary. |
| `POST` | `/api/persistence/verify` | Token Required | `{ targetPath }` | Calls `Win32SignatureApi.VerifyFileDetailed(targetPath, bypassCache: true)` returning PE/cert/loaded-by details. |
| `POST` | `/api/persistence/delete` | Token Required | `{ category, location, name, targetPath }` | Calls `Win32PersistenceApi.DeletePersistenceEntry`, logs `SecurityEvent`, broadcasts `PERSISTENCE_ALERT`. |

### 4. `SpywareController` (`backend/Controllers/SpywareController.cs`, route `/api/spyware`)
| Method | Route | Auth | Request / Query | Response / Side Effects |
|---|---|---|---|---|
| `GET` | `/api/spyware/status` | Exempt (`GET`) | — | Returns cached `SpywareDetectorService` findings (`keyloggers`, `screenCapturers`, `memoryThreats`, `lastScanUtc`, `isScanning`). |
| `POST` | `/api/spyware/scan` | Token Required | — | Triggers immediate `SpywareDetectorService.ForceScanNowAsync()` and returns fresh results. |
| `GET` | `/api/spyware/memory-threats` | Exempt (`GET`) | — | Runs `Win32MemoryScannerApi.ScanAllProcessesMemory()` directly (**dead wrapper in frontend**). |
| `POST` | `/api/spyware/terminate/{pid}` | Token Required | — | Calls `Win32ProcessApi.SafeKillProcess` and removes PID from cached findings. |
| `POST` | `/api/spyware/suspend/{pid}` | Token Required | — | Refuses critical processes; calls `Win32ProcessApi.SuspendProcess(pid)`. |
| `POST` | `/api/spyware/test` | Token Required | — | Broadcasts synthetic `SPYWARE_ALERT` WebSocket event (**not wrapped in `api.ts`**). |

### 5. `PersonalDefenseController` (`backend/Controllers/PersonalDefenseController.cs`, route `/api/personaldefense`)
| Method | Route | Auth | Request / Query | Response / Side Effects |
|---|---|---|---|---|
| `GET` | `/api/personaldefense/status` | Exempt (`GET`) | — | Aggregated status of `RansomwareCanaryService`, `StealerProtectionService`, and `PeripheralSecurityService`. |
| `POST` | `/api/personaldefense/canary/redeploy` | Token Required | — | Recreates decoy files in `Documents`, `Desktop`, `Pictures` and recomputes baseline SHA-256 hashes. |
| `POST` | `/api/personaldefense/canary/simulate` | Token Required | — | Writes `[SIMULATED RANSOMWARE ENCRYPTION]` to a decoy file (triggers real `RansomwareCanaryService` detection, auto-restores in `TestingLabModal`). |
| `POST` | `/api/personaldefense/stealer/simulate` | Token Required | — | Broadcasts simulated `STEALER_BLOCKED` + `THREAT_NEUTRALIZED` WS alert and logs `SecurityEvent`. |
| `POST` | `/api/personaldefense/badusb/simulate` | Token Required | — | Synthesizes a rapid 18-keystroke burst + simulated microcontroller HID event; broadcasts `BADUSB_ALERT`. |
| `POST` | `/api/personaldefense/clipboard/clear` | Token Required | — | Calls `Win32PeripheralApi.ClearClipboard()`. |
| `POST` | `/api/personaldefense/clipboard/toggle-autoclear` | Token Required | `{ enabled: bool }` | Toggles `PeripheralSecurityService.AutoClearClipboard` in memory (non-persistent across restart). |
| `POST` | `/api/personaldefense/lock-workstation` | Token Required | — | Calls `user32.dll!LockWorkStation()`. |

### 6. `ThreatDefenseController` (`backend/Controllers/ThreatDefenseController.cs`, route `/api/threatdefense`)
| Method | Route | Auth | Request / Query | Response / Side Effects |
|---|---|---|---|---|
| `GET` | `/api/threatdefense/status` | Exempt (`GET`) | — | Returns operational mode, shield status, active alerts/neutralized count (**dead wrapper in `api.ts`**). |
| `POST` | `/api/threatdefense/action` | Token Required | `{ action: "KILL"\|"SUSPEND"\|"RESUME"\|"WHITELIST", pid, processName, processPath, sha256Hash }` | Unified response action invoked from `ThreatWarningModal` (validates critical processes, kills/suspends/resumes/whitelists, logs `SecurityEvent`). |

### 7. `VaultController` (`backend/Controllers/VaultController.cs`, route `/api/vault`)
| Method | Route | Auth | Request / Query | Response / Side Effects |
|---|---|---|---|---|
| `GET` | `/api/vault` | Exempt (`GET`) | — | Lists all `Incidents` ordered by `Timestamp DESC`. |
| `GET` | `/api/vault/{id}` | Exempt (`GET`) | — | Single incident record (**dead wrapper in `api.ts`**). |
| `GET` | `/api/vault/{id}/image/{type}` | Exempt (`GET`) | `type = "screen" \| "webcam"` | Streams plaintext PNG/JPEG from `C:\ProgramData\SysGuard\Vault\` (validates canonical path stays inside vault root). |
| `GET` | `/api/vault/{id}/audio` | Exempt (`GET`) | — | Streams plaintext `.wav` audio with `enableRangeProcessing: true`. |
| `GET` | `/api/vault/{id}/verify` | Exempt (`GET`) | — | Recomputes single-record HMAC-SHA256 (`VerifyIncidentIntegrity`) (**dead wrapper in `api.ts`**). |
| `GET` | `/api/vault/verify-chain` | Exempt (`GET`) | — | Runs full `VerifyChain(incidents, anchor)` verifying monotonic sequence, `PreviousHash`, HMAC signatures, and external signed `chain_anchor.manifest`. |
| `GET` | `/api/vault/{id}/export` | Exempt (`GET`) | — | Returns structured forensic JSON bundle for an incident (**dead wrapper in `api.ts`**). |
| `DELETE` | `/api/vault/{id}` | Token Required | — | Deletes incident DB row + associated image/audio files (**BUG:** does not update `chain_anchor.manifest`, breaking subsequent `verify-chain`!). |
| `DELETE` | `/api/vault/clear-all` | Token Required | — | Deletes all incidents + vault media files (**BUG:** leaves stale `chain_anchor.manifest`, causing `DATABASE_WIPED_OR_ROLLED_BACK` on next verify). |

### 8. `SettingsController` (`backend/Controllers/SettingsController.cs`, route `/api/settings`)
| Method | Route | Auth | Request / Query | Response / Side Effects |
|---|---|---|---|---|
| `GET` | `/api/settings` | Exempt (`GET`) | — | Returns `DiscordWebhookUrl`, `EnableScreenCapture` (default `true`), `EnableWebcamCapture` (default `false`), `EnableAudioCapture` (default `false`), `EnableDiscordAlerts`, `OperationalMode`, `ActiveProtection` (alias), `SystemInfo` (OS, elevation, RAM, uptime). |
| `POST` | `/api/settings` | Token Required | Settings JSON object | Upserts keys in `Settings` table, updates `ProcessMonitorService.CurrentMode` immediately. **No URL validation on `DiscordWebhookUrl`.** |
| `POST` | `/api/settings/test-alert` | Token Required | — | Triggers simulated UAC/Admin incident, **unconditionally captures desktop screenshot (ignoring `EnableScreenCapture`)**, optionally webcam/audio, persists chained `IncidentRecord` + updates `chain_anchor.manifest`, sends Discord alert if configured, broadcasts `ADMIN_ALERT`. |

---

## 7. Background Services

All 7 services inherit `BackgroundService` (`IHostedService`) and are registered as singletons in `Program.cs`.

| Service | Cadence / Trigger | Data Sources / Native APIs | Persistence & WS Broadcasts | Enforcement & OperationalMode Adherence |
|---|---|---|---|---|
| **1. `ProcessMonitorService`** (`backend/Services/Background/ProcessMonitorService.cs`) | WMI `Win32_ProcessStartTrace` & `Win32_ProcessStopTrace` (fallback: `350ms` `Process.GetProcesses()` poll if WMI fails/un-elevated). | `System.Management`, `Win32ProcessApi`, `Win32SignatureApi`, `LolBinInspector`, `ScreenCaptureService`, `WebcamCaptureService`, `AudioRecordingService`, `DiscordAlertDispatcher`, `VaultStorageManager`. | Writes `Incidents` (chained HMAC + `chain_anchor.manifest`) and `SecurityEvents`. Broadcasts `PROCESS_START`, `PROCESS_EXIT`, `ADMIN_ALERT`, `AUDIO_READY`, `THREAT_NEUTRALIZED`. | **Respects `CurrentMode`:** `MonitorOnly` alerts only; `Protected` suspends/kills high-confidence LOLBins; `Strict` aggressively suspends/kills unverified/suspicious elevated launches. **BUG:** Non-transactional `SequenceNumber` calculation & `OrderByDescending(Timestamp)` race on concurrent launches (L496–526). |
| **2. `NetworkMonitorService`** (`NetworkMonitorService.cs`) | `4000ms` loop (`PeriodicTimer` / `Task.Delay`). | `Win32NetworkApi.GetAllActiveConnections()`. | None to DB. Broadcasts `NETWORK_UPDATE` (`totalConnections`, `suspiciousCount`, `topSuspicious`). | Passive telemetry only (no auto-blocking). |
| **3. `SpywareDetectorService`** (`SpywareDetectorService.cs`) | `12000ms` loop (+ on-demand `ForceScanNowAsync`). | `Win32HookApi.ScanRawInputKeyloggers`, `ScanScreenCaptureProcesses`, `Win32MemoryScannerApi.ScanAllProcessesMemory`, `Win32ProcessApi`. | Logs `SecurityEvents`. Broadcasts `SPYWARE_ALERT` and `THREAT_NEUTRALIZED`. | **SAFETY BUG (L93–118):** Completely ignores `ProcessMonitorService.CurrentMode` and `RevalidateProcess`! Unconditionally calls `SuspendProcess` + `KillProcess` on memory threats and `SuspendProcess` on keylogger/screen suspects even in `MonitorOnly` mode. |
| **4. `PersistenceMonitorService`** (`PersistenceMonitorService.cs`) | `15000ms` loop (initial baseline snapshot on startup, diffs subsequent scans). | `Win32PersistenceApi.GetAllPersistenceItems(includeAllWindowsTasks: false)` (hits 60s cache!). | Logs `SecurityEvents` on newly added entries. Broadcasts `PERSISTENCE_ALERT`. | Detection/alerting only. **Note:** Because `Win32PersistenceApi` caches for 60s and `PersistenceMonitorService` calls it without `forceRefresh: true`, effective detection latency is up to **60 seconds**, not 15 seconds. |
| **5. `RansomwareCanaryService`** (`RansomwareCanaryService.cs`) | Real-time `FileSystemWatcher` on `Documents`, `Desktop`, `Pictures` + `10000ms` SHA-256 reconciliation loop. | `FileSystemWatcher`, `SHA256`, `Win32RestartManagerApi.FindProcessLockingFile`, `Win32ProcessApi`. | Logs `SecurityEvents`. Broadcasts `RANSOMWARE_ALERT` and `THREAT_NEUTRALIZED`. | Respects `CurrentMode` and benign process exclusions (`explorer`, `searchindexer`, `msmpeng`, etc.). Terminates third-party locking PID only when attribution is verified and mode != `MonitorOnly`. Auto-recreates damaged decoys. |
| **6. `StealerProtectionService`** (`StealerProtectionService.cs`) | Real-time `FileSystemWatcher` (`Changed`/`Renamed`/`Deleted`) on Chrome, Edge, Brave, and Firefox credential directories. | `FileSystemWatcher`, `Win32RestartManagerApi.FindProcessLockingFile`, `Win32ProcessApi`, `Win32TrustedBaseline.IsLegitimateBrowserProcess`. | Logs `SecurityEvents`. Broadcasts `STEALER_BLOCKED` and `THREAT_NEUTRALIZED`. | **SAFETY & DETECTION BUGS (L276–306):** (1) Ignores `CurrentMode`, `RevalidateProcess`, and `IsCriticalWindowsProcess` — unconditionally suspends + kills any non-browser PID locking credential files! (2) `FileSystemWatcher` only fires on writes/renames, completely missing real infostealers that **read** (`OpenRead`) `Login Data` / `Cookies` without modifying them! |
| **7. `PeripheralSecurityService`** (`PeripheralSecurityService.cs`) | `1500ms` polling loop. | `Win32PeripheralApi` (ConsentStore webcam/mic, `GetRawInputDeviceList`, `AnalyzeKeyboardDevice`, `ReadClipboardText`, `AnalyzeClipboardContent`, `ClearClipboard`). | Logs `SecurityEvents`. Broadcasts `PERIPHERAL_UPDATE`, `BADUSB_ALERT`, `CLIPBOARD_ALERT`. | Auto-clears clipboard secrets after `15s` if `AutoClearClipboard == true`. **GAP:** Never calls `RecordKeystrokeSample` — live BadUSB timing detection is unwired. |

---

## 8. Windows Native Integrations

All 14 files in `backend/Services/Native/` plus `backend/Services/Network/GeoIpService.cs` were inspected line-by-line:

| File (Lines) | Native APIs / Win32 DLLs / Mechanism | Privileges | Key Confirmed Defects & Blind Spots |
|---|---|---|---|
| `LolBinInspector.cs` (310) | Managed regex + `Win32SignatureApi.VerifyFile` (for `rundll32` DLLs). 7 LOLBin rules. | Standard user | `parentName` parameter unused; `schtasks` exclusion dead; 16,384-char truncation bypass; name-only matching (rename bypass); misses `-encod`/`-w 1`/string concat/`cmd`/`wmic`/`msiexec`/`msbuild`/`curl`; `ShouldTerminate=true` on all findings. |
| `Win32DaclApi.cs` (47) | `advapi32!SetKernelObjectSecurity`, `kernel32!GetCurrentProcess`. | Process owner (`WRITE_DAC`) | `Deny Everyone` ACE inserted at index 0 before `Allow SYSTEM` (denies SYSTEM too); omits `PROCESS_CREATE_THREAD`/`VM_OPERATION`/`WRITE_DAC`; same-user owner still holds implicit `WRITE_DAC` and can revert the DACL. |
| `Win32DnsApi.cs` (205) | `dnsapi!DnsGetCacheDataTable` (undocumented). Shannon entropy + TLD/DynDNS lists. | Standard user | **Native memory leak:** `DnsFree` never called! **Whitelist bypass:** `domain.EndsWith(kd)` without leading dot (`evilgoogle.com` = `"Safe"`). Single `-` in first label disables DGA check. Blind to DoH/DoT; no PID attribution. |
| `Win32FirewallApi.cs` (115) | Zero P/Invoke — spawns unqualified `netsh` CLI (`Process.Start`). | **Administrator** | **Argument injection** via raw string interpolation of `ipAddress`, `executablePath`, `ruleName`; stdout-before-stderr pipe deadlock; `ExitCode` crash on timeout; `GetHashCode()` randomized rule names across restarts; `BlockExecutable` only blocks `dir=out`. |
| `Win32HookApi.cs` (159) | `user32!GetRegisteredRawInputDevices`, `GetWindowThreadProcessId`, `GetForegroundWindow` (unused). | Interactive user | **`ScanRawInputKeyloggers` is dead:** `GetRegisteredRawInputDevices` only returns the calling process's own registrations. Zero `WH_KEYBOARD_LL` or DXGI/`BitBlt` inspection. `ScanScreenCaptureProcesses` only matches 26 RAT names + `%TEMP%`/`%APPDATA%` paths. |
| `Win32MemoryScannerApi.cs` (223) | `kernel32!VirtualQueryEx`, `ReadProcessMemory`, `OpenProcess`, `CloseHandle`. | Admin + `SeDebugPrivilege` for elevated targets | **`KnownJitEngines` `.Contains()` bypass** (`"cmd"`, `"code"`, `"amd"`, `"node"` skip RWX checks); blind to RW->RX shellcode, stomped MZ headers, and `MEM_MAPPED`/`MEM_IMAGE` hollowing; stops at `0x7FFFFFFF0000` (8 TB vs 128 TB x64 VA). |
| `Win32NetworkApi.cs` (305) | `iphlpapi!GetExtendedTcpTable`, `GetExtendedUdpTable`, `SetTcpEntry`. | User (read) / **Admin** (`SetTcpEntry`) | **100% blind to IPv6** (`AF_INET6` declared, unused); no `ERROR_INSUFFICIENT_BUFFER` retry loop; IPv6 passed to `CloseTcpConnection` silently truncates to 4 bytes; narrow 4-process suspicious list. |
| `Win32PeripheralApi.cs` (517) | `user32!OpenClipboard`/`CloseClipboard`/`EmptyClipboard`/`GetClipboardData`/`LockWorkStation`/`GetRawInputDeviceList`/`GetRawInputDeviceInfo`, `kernel32!GlobalLock`/`GlobalUnlock`, HKCU `ConsentStore`. | Interactive user | `IsSuspiciousMicrocontroller` is permanently `false` (dead variable); `RecordKeystrokeSample` has no live caller and negative-delta bug on non-monotonic timestamps; BIP39 regex matches any 12/24 English words and leaks 3 words (33 bits) in `MaskedSnippet`; `sk-` regex misses `sk-proj-`; `EmptyClipboard` misses Win+V history. |
| `Win32PersistenceApi.cs` (1116) | `Microsoft.Win32.Registry`, WMI `root\subscription`, `schtasks.exe`, COM `WScript.Shell`, `Win32SignatureApi`. | User (partial read) / **Admin** (WMI, HKLM, All Users) | **WQL injection** (`DeleteWmiConsumer`), **argument injection** (`DeleteScheduledTask`), **arbitrary file delete** (`DeleteStartupFile` deletes any `targetPath` & allows `..\`), **arbitrary registry delete**; English-only `schtasks` CSV parsing; misses WMI `ActiveScriptEventConsumer` & `Userinit` comma-chained binaries; non-restorable JSON backups; COM RCW leak. |
| `Win32ProcessApi.cs` (642) | `kernel32!OpenProcess`/`CloseHandle`/`QueryFullProcessImageName`/`CreateToolhelp32Snapshot`/`Process32First`/`Next`/`TerminateProcess`/`GetProcessTimes`, `advapi32!OpenProcessToken`/`GetTokenInformation`, `ntdll!NtSuspendProcess`/`NtResumeProcess`/`NtQueryInformationProcess`. | User (own) / **Admin + `SeDebugPrivilege`** | **Stale unbounded `_hashCache`** keyed only by path (never detects file overwrite) holding global lock during disk I/O; **`RevalidateProcess` never checks `expectedPath`** and fails open if creation time is null; `ERROR_ACCESS_DENIED` mislabeled `"Protected (PPL)"`; TOCTOU across separate `OpenProcess` calls. |
| `Win32RestartManagerApi.cs` (87) | `rstrtmgr!RmStartSession`, `RmEndSession`, `RmRegisterResources`, `RmGetList`. | Standard user | Only returns `processInfo[0]` (drops attacker PID if Defender/SearchIndexer holds handle 0); misses ephemeral handles (<5ms open/read/close); `strSessionKey` marshaling quirk; no second `ERROR_MORE_DATA` retry. |
| `Win32SecurityApi.cs` (169) | `advapi32!OpenProcessToken`/`LookupPrivilegeValue`/`AdjustTokenPrivileges`, `psapi!EmptyWorkingSet`. | Admin for `SeDebugPrivilege` | **`EnableSeDebugPrivilege` ignores `ERROR_NOT_ALL_ASSIGNED (1300)`** and falsely reports success; **`SecureVaultDirectory` never disables inherited ACLs** (`BUILTIN\Users` keeps read access); `TrimWorkingSet` (unused in live loop after perf audit, still compiled) triggers stop-the-world Gen-2 GCs. |
| `Win32SignatureApi.cs` (1078) | `wintrust!WinVerifyTrust`, `CryptCATAdminAcquireContext2`/`AcquireContext`/`ReleaseContext`/`CalcHashFromFileHandle2`/`EnumCatalogFromHash`/`CatalogInfoFromContext`/`ReleaseCatalogContext`. | Standard user (Admin for cross-proc `Modules`) | **Stale unbounded `_sigCache`** keyed only by path; **`WTD_REVOCATION_CHECK_NONE (0x10)` misplaced in `fdwRevocationChecks` + cache-only retrieval** (revoked certs can pass); **`"Verified_Microsoft"` spoofable** via `signer.Contains("Microsoft")`; `StateClosedCleanly` hardcoded `true` before `finally`; `FindProcessesLoadingModule` leaks undisposed `Process` handles on early break. |
| `Win32TrustedBaseline.cs` (84) | Static `HashSet<string>` whitelists. | None | **Unreachable dead code in `IsCriticalWindowsProcess`:** name-only check returns `true` before path check, making malware named `svchost.exe`/`lsass.exe` in `C:\Temp` unkillable! Name-only browser/vendor trust; `GetFileNameWithoutExtension("SysGuard.Backend")` returns `"SysGuard"` (mismatch bug). |
| `GeoIpService.cs` (269) | `HttpClient` -> `GET http://ip-api.com/json/`, `POST http://ip-api.com/batch` (max 50 IPs). | Standard user + internet | **Plaintext HTTP exfiltration** of all external peer IPs + leaked CGNAT (`100.64.0.0/10`)/IPv6 ULA/multicast; **hardcoded developer IP/city** (`103.166.151.33`, Faisalabad, Pakistan, `Asia/Karachi`); offline fallback permanently pollutes `_cache[ip]` with no TTL. |

---

## 9. Security Modules (End-to-End Execution Traces)

| # | Security Module | OS Signal -> Backend Service -> DB / Storage -> WebSocket Event -> UI View -> User Action |
|---|---|---|
| 1 | **Process Creation & Privilege Escalation Monitoring** | WMI `Win32_ProcessStartTrace` (or 350ms poll) -> `ProcessMonitorService` -> `Win32ProcessApi.IsProcessElevated` + `Win32SignatureApi.VerifyFile` + `GetFileSha256` -> if elevated & non-whitelisted: captures forensics, persists `IncidentRecord` + `chain_anchor.manifest` -> broadcasts `PROCESS_START` & `ADMIN_ALERT` -> `ProcessesView`, `OverviewView`, `VaultView`, `ThreatWarningModal` -> Suspend / Resume / Kill / Whitelist. |
| 2 | **LOLBin Command-Line Inspection** | Process start command line -> `ProcessMonitorService` -> `LolBinInspector.Inspect` (7 binaries, Base64 decode, `rundll32` DLL verify) -> logs `SecurityEvent` -> if `Protected`/`Strict`: `SafeKillProcess` -> broadcasts `THREAT_NEUTRALIZED` -> `ThreatWarningModal` / `ProcessesView` -> Kill / Whitelist. |
| 3 | **Authenticode & Catalog Verification** | File path -> `Win32SignatureApi.VerifyFile` / `VerifyFileDetailed` -> `WinVerifyTrust` (`WTD_CHOICE_FILE` -> fallback `WTD_CHOICE_CATALOG` SHA256/SHA1) -> cached in `_sigCache` -> returned via `/api/processes` & `/api/persistence/verify` -> badges & inspector drawer in `ProcessesView` / `PersistenceView`. |
| 4 | **Persistence Monitoring & Remediation** | Registry / Startup / `schtasks` / WMI `root\subscription` / DLL extensions -> `Win32PersistenceApi` + `PersistenceMonitorService` (15s loop, 60s cache) -> logs `SecurityEvent` on new items -> broadcasts `PERSISTENCE_ALERT` -> `PersistenceView` -> Inspect (`verify`) / Delete (`POST /api/persistence/delete`, writes JSON backup). |
| 5 | **Live Network & GeoIP Telemetry** | `iphlpapi!GetExtendedTcpTable`/`UdpTable` (IPv4 only) -> `NetworkMonitorService` (4s WS) & `NetworkController` (poll + `GeoIpService` HTTP batch) -> broadcasts `NETWORK_UPDATE` -> `NetworkView` & `GlobalMapView` -> Block IP / Block App (`netsh`). |
| 6 | **DNS Cache & DGA / Suspicious TLD Analysis** | `dnsapi!DnsGetCacheDataTable` -> `Win32DnsApi.AssessDomain` (Shannon entropy >= 3.65, 20 TLDs, 11 DynDNS) -> `GET /api/network/dns-cache` (6s poll) -> `NetworkView` DNS tab -> "Block Domain" (**broken:** passes domain to IP `netsh` rule). |
| 7 | **Host Firewall Enforcement** | User action -> `POST /api/network/block` -> `Win32FirewallApi` (`netsh advfirewall`) -> inserts `FirewallRuleRecord` + `SecurityEvent` -> broadcasts `FIREWALL_ACTION` -> `NetworkView` Firewall Rules tab -> Unblock (`DELETE /api/network/firewall-rules/{id}`). |
| 8 | **Fileless / In-Memory Malware Scanner** | `VirtualQueryEx` + `ReadProcessMemory` -> `Win32MemoryScannerApi` -> `SpywareDetectorService` (12s loop) -> logs `SecurityEvent` + **unconditional suspend/kill** -> broadcasts `SPYWARE_ALERT` / `THREAT_NEUTRALIZED` -> `SpywareView` -> Manual Scan / Suspend / Terminate. |
| 9 | **Keylogger & Screen-Capture Detection** | `Win32HookApi` (`GetRegisteredRawInputDevices` [broken/self-only] + RAT name/`%TEMP%` path heuristic) -> `SpywareDetectorService` -> logs `SecurityEvent` + unconditional suspend -> broadcasts `SPYWARE_ALERT` -> `SpywareView` -> Suspend / Terminate. |
| 10 | **Ransomware Canary Honeypots** | `FileSystemWatcher` + 10s SHA-256 reconciliation on `Documents`/`Desktop`/`Pictures` decoys -> `RansomwareCanaryService` -> `Win32RestartManagerApi.FindProcessLockingFile` -> kills un-excluded third-party holder (if mode != `MonitorOnly`) + restores decoy -> logs `SecurityEvent` -> broadcasts `RANSOMWARE_ALERT` -> `OverviewView` / `TestingLabModal` -> Redeploy / Simulate. |
| 11 | **Browser Infostealer Credential Traps** | `FileSystemWatcher` (`Changed`/`Renamed` only) on Chrome/Edge/Brave/Firefox DBs -> `StealerProtectionService` -> `Win32RestartManagerApi` -> **unconditional suspend+kill** on non-browser PID -> logs `SecurityEvent` -> broadcasts `STEALER_BLOCKED` / `THREAT_NEUTRALIZED` -> `StealerTrapsView` -> Simulate. |
| 12 | **USB / BadUSB Hardware Classification** | `GetRawInputDeviceList` (1.5s) -> `Win32PeripheralApi.AnalyzeKeyboardDevice` (VID/PID table; timing hook unwired) -> `PeripheralSecurityService` -> logs `SecurityEvent` -> broadcasts `PERIPHERAL_UPDATE` / `BADUSB_ALERT` -> `PeripheralsView` -> Simulate / Lock PC. |
| 13 | **Webcam & Microphone Active Access Audit** | HKCU `ConsentStore\{webcam|microphone}` (1.5s) -> `PeripheralSecurityService` -> broadcasts `PERIPHERAL_UPDATE` -> `PeripheralsView` -> Read-only visibility (no kill button per webcam/mic app). |
| 14 | **Clipboard Secret Protection** | `OpenClipboard`/`GetClipboardData` (1.5s) -> `Win32PeripheralApi.AnalyzeClipboardContent` (PEM, API keys, 12/24-word seed, ETH/BTC) -> `PeripheralSecurityService` -> optional 15s auto-clear -> broadcasts `CLIPBOARD_ALERT` -> `PeripheralsView` -> Clear Now / Toggle Auto-Clear. |
| 15 | **Forensic Evidence Vault & Chain Integrity** | `ProcessMonitorService` / `SettingsController.test-alert` -> `ScreenCaptureService` + `WebcamCaptureService` + `AudioRecordingService` -> `VaultStorageManager` (DPAPI HMAC key + `chain_anchor.manifest`) + SQLite `Incidents` -> `VaultController` -> `VaultView`, `AudioPlayer`, `LightboxModal`, `TestingLabModal (TC-12)` -> View / Play / Verify Chain / Delete. |
| 16 | **Self-Defense & Local API Hardening** | `Win32DaclApi.ProtectCurrentProcess()` + `LocalApiSecurityManager` (256-bit token + DACL file) + `Program.cs` auth/CORS/WS middleware -> `api.ts` + `useTelemetryWs.ts` -> Automatic bootstrap & `X-SysGuard-Token` injection. |

---

## 10. Forensics and Sensitive Capabilities

### Forensic Capture Services (`backend/Services/Forensics/`)
1. **`ScreenCaptureService.cs`:** Uses `System.Drawing.Graphics.CopyFromScreen` (GDI+) to capture the primary display (`1920x1080` or primary screen bounds via `Win32` `GetSystemMetrics`) and writes an **unencrypted PNG** (`screen_{timestamp}_{guid}.png`) to `C:\ProgramData\SysGuard\Vault\`.
   - **Default State:** `EnableScreenCapture` defaults to **`true`** (`ProcessMonitorService.cs:441`, `SettingsController.cs:53`).
   - **Toggle Bypass Bug:** `SettingsController.TriggerTestAlert()` (`SettingsController.cs:184`) invokes `_screenCapture.CaptureScreen(...)` unconditionally, ignoring `EnableScreenCapture == false`!
2. **`WebcamCaptureService.cs`:** Uses `OpenCvSharp4` (`new VideoCapture(0)`) to grab a single camera frame, saving an **unencrypted JPEG** (`webcam_{timestamp}_{guid}.jpg`).
   - **Default State:** `EnableWebcamCapture` defaults to **`false`**. When disabled or if no camera is available, renders a dark placeholder JPEG (`"WEBCAM CAPTURE DISABLED"` or `"NO CAMERA DETECTED"`) using `System.Drawing` so UI image slots never 404.
3. **`AudioRecordingService.cs`:** Uses `NAudio` (`WaveInEvent`, `16 kHz`, `16-bit`, mono) to record a **10-second unencrypted WAV** (`audio_{timestamp}_{guid}.wav`) asynchronously in the background after an elevated launch, updates the incident's `AudioPath` in SQLite, and broadcasts `AUDIO_READY` over WebSocket.
   - **Default State:** `EnableAudioCapture` defaults to **`false`**. Checked inside `AudioRecordingService.cs:36–48`. Audio files are **never** uploaded to Discord.
4. **`VaultStorageManager.cs`:** Manages `C:\ProgramData\SysGuard\Vault\`, DPAPI-encrypted `vault_hmac.key` (`DataProtectionScope.CurrentUser`), and HMAC-signed `chain_anchor.manifest` (detailed in Section 16).
5. **`DiscordAlertDispatcher.cs`:** Sends `multipart/form-data` HTTP POST requests to the user-configured `DiscordWebhookUrl` containing a JSON embed (`MachineName`, `UserName`, `ProcessName`, `Pid`, `CommandLine`, `Timestamp`, local `AudioPath`) plus file attachments `snapshot.png` and `webcam.jpg` (if present on disk).

### Privacy, Consent & Data-Exposure Analysis
- **No Per-Capture User Consent or Visual Indicator:** When `EnableScreenCapture` (default `true`), `EnableWebcamCapture`, or `EnableAudioCapture` is enabled, SysGuard silently captures screen/camera/microphone data upon non-whitelisted elevated `.exe` launches without an interactive prompt, tray notification, or recording badge.
- **Unencrypted Sensitive Media at Rest:** Desktop screenshots (which may contain passwords, banking sessions, private messages), webcam photos, 10-second ambient room audio recordings, full CLI arguments (which may contain tokens/passwords), and `sysguard.db` are stored in **plaintext** under `C:\ProgramData\SysGuard\`.
- **Broken Vault Directory Isolation:** Because `Win32SecurityApi.SecureVaultDirectory` never strips inherited `C:\ProgramData` ACEs (`SetAccessRuleProtection` is omitted), any other non-admin Windows user on the same machine can read all captured media and `sysguard.db`.
- **Unauthenticated Local Media Streaming:** `GET /api/vault/{id}/image/{type}` and `GET /api/vault/{id}/audio` are exempt from `X-SysGuard-Token` authentication (`Program.cs:160`), letting any local process on the host download screenshots and audio recordings over `http://127.0.0.1:5050`.
- **External Data Exfiltration Risks:**
  - `DiscordWebhookUrl` is saved in plaintext SQLite without URL/domain validation (`SettingsController.cs`) — an attacker or misconfiguration can point it to any arbitrary HTTP/HTTPS endpoint (SSRF / automated screenshot+command-line exfiltration).
  - `GeoIpService` sends every external TCP connection's IP address in plaintext HTTP to `ip-api.com` automatically with no user opt-in toggle.

---

## 11. Database Schema

### Storage Engine & Configuration (`backend/Data/SysGuardDbContext.cs` & `backend/Program.cs`)
- **Path:** `C:\ProgramData\SysGuard\sysguard.db`
- **Provider:** EF Core `10.0.14` (`Microsoft.EntityFrameworkCore.Sqlite`), connection string `Data Source=C:\ProgramData\SysGuard\sysguard.db;Cache=Shared`.
- **SQLite PRAGMAs applied on startup (`Program.cs:86–90`):**
  - `PRAGMA journal_mode=WAL;`
  - `PRAGMA synchronous=NORMAL;`
  - `PRAGMA cache_size=-2000;` (~2 MB page cache cap to keep RAM low)
  - `PRAGMA temp_store=MEMORY;`
- **Schema Synchronization:** Uses `Database.EnsureCreated()` + raw try/catch `ALTER TABLE Incidents ADD COLUMN ...` statements (`Program.cs:92–95`). There are **no EF Core Migrations** (`__EFMigrationsHistory` does not exist).
- **Foreign Keys & Relationships:** **ZERO foreign key relationships.** All 5 tables are completely independent flat tables.

### Table Definitions (5 Entities)

| Table (`DbSet`) | Entity File | Primary Key & Indexes | Columns & Notes |
|---|---|---|---|
| `Incidents` | `IncidentRecord.cs` | PK: `Id` (`int`, auto-inc). No explicit indexes. | `Timestamp` (UTC), `ProcessName`, `ProcessId`, `ProcessPath`, `CommandLine`, `ParentProcessName`, `Sha256Hash`, `SignatureStatus`, `UserName`, `ScreenshotPath`, `WebcamPath`, `AudioPath`, `DiscordNotified` (`bool`), `SequenceNumber` (`long`), `PreviousHash` (`string`), `EvidenceIntegrityHash` (`string`). |
| `FirewallRules` | `FirewallRuleRecord.cs` | PK: `Id` (`int`). | `RuleName`, `TargetType` (`"IP"` \| `"APP"`), `TargetValue`, `Action` (`"Block"`), `Reason`, `CreatedAt` (UTC). |
| `WhitelistedHashes` | `ProcessWhitelistRecord.cs` | PK: `Id` (`int`). Unique index on `Sha256Hash` (`SysGuardDbContext.cs:20`). | `Sha256Hash`, `ProcessName`, `FilePath`, `AddedAt` (UTC). |
| `SecurityEvents` | `SecurityEventRecord.cs` | PK: `Id` (`int`). Index on `Timestamp` (`SysGuardDbContext.cs:24`). | `Timestamp` (UTC), `EventType`, `Severity`, `SourceModule`, `Title`, `Description`, `ProcessId`, `ProcessName`, `ActionTaken`. |
| `Settings` | `SettingRecord.cs` | PK: `Key` (`string`). | `Key`, `Value`, `UpdatedAt` (UTC). Stores `DiscordWebhookUrl`, `EnableScreenCapture`, `EnableWebcamCapture`, `EnableAudioCapture`, `EnableDiscordAlerts`, `OperationalMode`. |

### Database Lifecycle & Confirmed Defects
- **Write-Only `SecurityEvents` Table:** `SecurityEvents` has **13 write sites** across controllers and background services, **0 read endpoints** (`GET /api/events` does not exist), and **0 pruning/retention policies** — rows accumulate indefinitely without ever being exposed to the user or exported.
- **Plaintext Credentials in `Settings`:** `DiscordWebhookUrl` is stored unencrypted in SQLite and returned verbatim by unauthenticated `GET /api/settings`.
- **Non-Atomic Chain Inserts (`ProcessMonitorService.cs:496–526`):** Computes `SequenceNumber = Max(SequenceNumber) + 1` and fetches `lastIncident` ordered by `Timestamp` (not `SequenceNumber`) outside any SQLite transaction or lock — concurrent elevated process launches can collide on `SequenceNumber` or link to the wrong `PreviousHash`.

---

## 12. Authentication and Application Security

### Authentication Architecture (`LocalApiSecurityManager.cs` & `Program.cs`)
- **Token Generation:** On startup, `LocalApiSecurityManager` generates a 32-byte (`256-bit`) cryptographically random token (`RandomNumberGenerator.GetBytes(32)`) encoded as 64 lowercase hex characters (`Convert.ToHexString(...).ToLowerInvariant()`).
- **On-Disk Persistence & ACLs:** Writes the token to `C:\ProgramData\SysGuard\Security\session.token` and hardens file ACLs via `FileSecurity.SetAccessRuleProtection(true, false)` (disabling inheritance) granting `FullControl` strictly to `SYSTEM`, `Administrators`, and the current user SID.
- **Validation:** `ValidateToken(string? supplied)` compares UTF-8 bytes with `CryptographicOperations.FixedTimeEquals` (constant-time comparison preventing timing side channels).
- **SPA Bootstrap (`GET /api/auth/token`, `Program.cs:193–220`):**
  - Enforces `Sec-Fetch-Site` (`same-origin`, `none`, or absent) and `Origin` allowlist (`http://localhost:5050`, `http://127.0.0.1:5050`, `http://localhost:5173`, `http://127.0.0.1:5173`).
  - Sets `Cache-Control: no-store, no-cache, must-revalidate`.
  - Allows zero-login browser bootstrap for the local Expo SPA while blocking cross-site browser requests (CSRF/cross-origin token theft).
- **CORS (`Program.cs:66–77`):** Restricts cross-origin browser access to `:5173` and `:5050` on `localhost`/`127.0.0.1`.
- **WebSocket Auth (`Program.cs:233–251`):** Rejects `/ws/telemetry` upgrade requests unless `?token=<token>` query string or `X-SysGuard-Token` header passes `ValidateToken`.

### Trust Boundaries & Confirmed Auth Weaknesses
1. **All `GET` Endpoints Unauthenticated (`Program.cs:160`):** Any non-browser local process (e.g., local malware or another Windows user on the machine) can call `GET http://127.0.0.1:5050/api/settings` (stealing `DiscordWebhookUrl`), `GET /api/vault` + `/api/vault/{id}/image/screen` + `/audio` (stealing all captured screenshots/audio), `GET /api/processes`, and `GET /api/network/connections` with zero authentication.
2. **Same-User / Local Non-Browser Token Bootstrap:** Because `GET /api/auth/token` accepts requests when `Origin` and `Sec-Fetch-Site` headers are absent (standard for non-browser HTTP clients like `curl`, PowerShell, or local malware running on the same host), **any local process (even another non-admin Windows user!)** can call `GET http://127.0.0.1:5050/api/auth/token` over loopback TCP and obtain the live bearer token — completely bypassing the DACL protection on `session.token`! With that token, the process can call `POST /api/shutdown`, delete firewall rules, whitelist malware hashes, or wipe the Vault.
3. **Token Exposure in WebSocket Query String:** Passing `?token=<hex>` in the WebSocket URL places the bearer token in proxy/diagnostic logs and browser devtools history (browser WebSocket API limitation, mitigated by loopback-only binding).
4. **No Token Refresh on Backend Restart:** `api.ts` caches `sessionToken` in memory once and never re-fetches on HTTP `401`; restarting the backend breaks all UI mutating calls and WebSocket reconnects until a manual page refresh.
5. **Process Self-Protection (`Win32DaclApi.cs`):** Denies `PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME | PROCESS_VM_WRITE` to `Everyone`, but omits `WRITE_DAC`, `PROCESS_CREATE_THREAD`, and `PROCESS_VM_OPERATION`. Same-user malware owns the process object (implicit `WRITE_DAC`) and can rewrite the DACL, and any elevated admin with `SeDebugPrivilege` bypasses DACLs entirely.

---

## 13. Frontend Architecture

### Root Setup & Theme
- **`frontend/index.html`:** Still uses default Vite `<title>frontend</title>`.
- **`frontend/src/main.tsx`:** Wraps `<App />` in `<React.StrictMode>` and `<ThemeProvider>`.
- **`frontend/src/context/ThemeContext.tsx`:** Toggles `dark` class on `document.documentElement`, persisted in `localStorage` (`"sysguard-theme"`, default `"dark"`).
- **`frontend/src/App.tsx` (13.2 KB):**
  - Central state holder for `activeTab` (`overview` | `processes` | `network` | `map` | `persistence` | `spyware` | `stealer` | `peripherals` | `vault`), polling intervals (`4000ms` processes/connections/vault, `6000ms` spyware/personal-defense), WebSocket hook (`useTelemetryWs`), toast notifications, `SettingsModal`, `TestingLabModal`, `ThreatWarningModal`, and `LightboxModal`.

### All 16 React Components (`frontend/src/components/`)
| Component | Lines/Size | Purpose & Notable Code Reality |
|---|---|---|
| `common/Sidebar.tsx` | 7.7 KB | Left navigation rail across 9 views + operational mode indicator + Testing Lab trigger. |
| `common/Header.tsx` | 4.9 KB | Top bar with search/refresh, theme toggle, settings button, WS connection badge. Contains dead `handleTestAlert` helper. |
| `common/ThreatWarningModal.tsx` | 8.3 KB | Blocking modal triggered by critical WS threats; invokes `POST /api/threatdefense/action` (Kill/Suspend/Resume/Whitelist). |
| `common/TestingLabModal.tsx` | 17.4 KB | 12 interactive Expo demo test cards (`TC-01`..`TC-12`). **BUG:** `TC-08` ("Ransomware Canary Tampering Test") mistakenly calls `api.triggerTestAlert()` (admin screenshot alert) instead of `api.simulateCanary()`! `TC-12` is the **only** UI trigger for `GET /api/vault/verify-chain`. |
| `common/LightboxModal.tsx` | 3.2 KB | Fullscreen preview modal for Vault screenshot/webcam images. |
| `dashboard/OverviewView.tsx` | 20.4 KB | KPI cards, Recharts live telemetry graph, recent threats, canary status. **Decorative UI:** Chart `activity` series is synthetic & labeled `"1500ms TICK"` despite `4000ms` actual polling. |
| `processes/ProcessesView.tsx` | 21.0 KB | Process table with elevation/signature/LOLBin badges, search/filter, Suspend/Resume/Kill/Whitelist buttons. |
| `network/NetworkView.tsx` | 32.3 KB | 3 sub-tabs: Active Sockets, DNS Cache (6s poll), Firewall Rules. **BUG (L552):** "Block Domain" calls `api.blockTarget('IP', domain)` which `netsh` rejects! |
| `map/GlobalMapView.tsx` + `worldGeoData.ts` | 37.3 KB + 137 KB | HTML5 2D Canvas world map (286 Natural Earth polygons) with animated arcs from host location to remote GeoIP coordinates. **Bugs/Decorative:** Hardcodes fallback Faisalabad host coordinates; injects **6 fake demo nodes** whenever filtered connections = 0 (even on "Suspicious" tab!); resets animations on every 4s poll/pan. |
| `persistence/PersistenceView.tsx` | 47.3 KB | 5-category persistence auditor with inline detail drawer calling `POST /api/persistence/verify` and `POST /api/persistence/delete`. |
| `spyware/SpywareView.tsx` | 25.0 KB | Displays keylogger, screen-capture, and memory-threat cards + Manual Scan / Suspend / Terminate. Empty-state diagnostic cards are static hardcoded UI. |
| `stealer/StealerTrapsView.tsx` | 13.9 KB | Displays browser trap paths (Chrome/Edge/Brave/Firefox) and simulate button. `"ARMED"` badges are static UI. |
| `peripherals/PeripheralsView.tsx` | 15.3 KB | Displays connected HID keyboards, ConsentStore webcam/mic active apps, clipboard alerts, auto-clear toggle, Lock PC, and BadUSB simulation. `"ARMED"` badges are static UI. |
| `vault/VaultView.tsx` | 29.7 KB | Incident gallery with screenshot/webcam thumbnails, `AudioPlayer`, delete/clear-all buttons. **Missing UI controls:** No buttons for `verifyIncident`, `verifyIncidentChain`, or `exportIncidentJson` (even though backend & `api.ts` expose them). |
| `vault/AudioPlayer.tsx` | 8.3 KB | HTML5 `<audio>` player streaming `/api/vault/{id}/audio` with a **decorative synthetic sine-wave `<canvas>`** waveform (not real FFT/PCM data). |
| `vault/SettingsModal.tsx` | 16.7 KB | Configures `OperationalMode`, Screen/Webcam/Audio toggles, Discord webhook URL, Test Alert button, and clean Shutdown button (`POST /api/shutdown` — actually wired only if called; note `api.ts` check below). |

---

## 14. Frontend-to-Backend Integration

### `frontend/src/services/api.ts` Integration Map
`api.ts` configures an Axios instance (`baseURL: '/api'`), bootstraps `sessionToken` via `GET /api/auth/token`, injects `X-SysGuard-Token` via request interceptor, and exposes **39 properties** (`37` async HTTP wrappers + `2` URL builders `getScreenshotUrl` / `getAudioUrl`).

#### Verified Gaps & Mismatches
1. **6 Dead `api.ts` Wrappers (0 call sites in any component):**
   - `getShieldStatus()` (`GET /api/threatdefense/status`)
   - `closeSocket()` (`POST /api/network/connections/close`)
   - `getMemoryThreats()` (`GET /api/spyware/memory-threats`)
   - `getIncidentById()` (`GET /api/vault/{id}`)
   - `verifyIncident()` (`GET /api/vault/{id}/verify`)
   - `exportIncidentJson()` (`GET /api/vault/{id}/export`)
2. **3 Backend Endpoints Not Wrapped in `api.ts`:**
   - `POST /api/processes/lolbin/inspect`
   - `POST /api/spyware/test`
   - `POST /api/shutdown` (only invoked via scripts/direct curl or custom fetch, not through `api.ts`)
3. **Broken Feature — "Block Domain" (`NetworkView.tsx:552`):** Sends a domain name to `POST /api/network/block` with `targetType: "IP"`, causing `netsh advfirewall` to fail with invalid IP syntax.
4. **Wrong Endpoint in Demo Test (`TestingLabModal.tsx` `TC-08`):** Ransomware Canary test card invokes `POST /api/settings/test-alert` instead of `POST /api/personaldefense/canary/simulate`.
5. **Unauthenticated Media Tags:** `VaultView` `<img>` tags and `AudioPlayer` `<audio>` tags load `/api/vault/{id}/image/*` and `/api/vault/{id}/audio` directly via browser URL without auth headers (relying on the backend's `GET` auth exemption).

---

## 15. WebSocket and Telemetry Architecture

### Wire Envelope (`backend/Services/WebSockets/TelemetryMessage.cs`)
```json
{
  "type": "ADMIN_ALERT",
  "timestamp": "2026-12-08T16:30:00.000Z",
  "payload": {
    "id": 42,
    "processName": "powershell.exe",
    "processId": 8192,
    "signatureStatus": "Verified_Microsoft",
    "screenshotPath": "screen_20261208_redacted.png"
  }
}
```
*(CamelCase serialized via `System.Text.Json` inside `TelemetryWebSocketHub.BroadcastAsync`; no schema version, sequence number, or HMAC envelope signature.)*

### Hub Implementation (`TelemetryWebSocketHub.cs`)
- Stores active clients in `ConcurrentDictionary<string, WebSocket>`.
- Receives/drains incoming frames in a `while (ws.State == Open)` loop (ignores client messages; server-to-client push only).
- `BroadcastAsync` serializes once to UTF-8 bytes and iterates active sockets, catching exceptions and removing closed/faulted sockets.

### Event Types Broadcasted vs. Frontend Handling (`useTelemetryWs.ts` & `App.tsx`)
| Event `Type` | Emitted By | Handled in `App.tsx`? | Confirmed Contract Mismatches / Bugs |
|---|---|---|---|
| `PROCESS_START` / `PROCESS_EXIT` | `ProcessMonitorService` | Yes | Updates process feed. |
| `ADMIN_ALERT` | `ProcessMonitorService`, `SettingsController` | Yes | Triggers toast & refreshes Vault incidents. |
| `AUDIO_READY` | `AudioRecordingService` | Yes | Refreshes Vault incidents so `AudioPlayer` appears. |
| `NETWORK_UPDATE` | `NetworkMonitorService` | Yes | Updates overview KPIs. |
| `FIREWALL_ACTION` | `NetworkController` | Yes | Toast + refreshes firewall rules. |
| `SPYWARE_ALERT` | `SpywareDetectorService`, `SpywareController` | Partial | **BUG:** `App.tsx` omits `setMemoryThreats(...)` when handling `SPYWARE_ALERT`! |
| `THREAT_NEUTRALIZED` | `ProcessMonitorService`, `SpywareDetectorService`, `RansomwareCanaryService`, `StealerProtectionService` | Yes | Opens `ThreatWarningModal` / toast. |
| `RANSOMWARE_ALERT` | `RansomwareCanaryService` | Yes | Opens critical alert & refreshes personal defense. |
| `STEALER_BLOCKED` | `StealerProtectionService`, `PersonalDefenseController` | Partial | **BUG:** Duplicates `THREAT_NEUTRALIZED` and reads nonexistent `payload.targetBrowser`! |
| `PERSISTENCE_ALERT` | `PersistenceMonitorService`, `PersistenceController` | Partial | **BUG:** `PersistenceController.DeleteEntry` omits `payload.type`, rendering `"undefined at ..."` in UI toast! |
| `PERIPHERAL_UPDATE` | `PeripheralSecurityService` | Yes | Updates webcam/mic/keyboard state. |
| `BADUSB_ALERT` | `PeripheralSecurityService`, `PersonalDefenseController` | Partial | **BUG:** Frontend reads nonexistent `payload.deviceName` and displays `payload.risk` (`"Warning"`) inside `"Threat Neutralized"` toast! |
| `CLIPBOARD_ALERT` | `PeripheralSecurityService` | Yes | Shows clipboard secret warning toast. |

### Client Reconnection Bug (`frontend/src/hooks/useTelemetryWs.ts`)
- Under React 19 `<StrictMode>` (double-mount in dev), closing the first WebSocket triggers `onclose`, which schedules a `setTimeout(..., 3000)` reconnect without checking an `unmounted` ref or detaching `ws.onclose = null`, potentially opening **two simultaneous WebSocket connections** and doubling all toasts/events. Also fails permanently after backend restart because it reuses the stale initial `sessionToken`.

---

## 16. Evidence Storage and Integrity

### Cryptographic Design (`VaultStorageManager.cs` & `VaultController.cs`)
1. **DPAPI-Protected HMAC Key (`C:\ProgramData\SysGuard\Vault\vault_hmac.key`):**
   - On first run, generates 32 cryptographically random bytes (`RandomNumberGenerator.GetBytes(32)`), wraps them with `ProtectedData.Protect(key, entropy, DataProtectionScope.CurrentUser)`, and saves to disk.
   - `VaultStorageManager` caches the decrypted key in memory for HMAC-SHA256 signing and verification.
2. **Per-Incident Monotonic Hash Chain (`VaultController.ComputeIncidentSignature`):**
   - Each `IncidentRecord` stores `SequenceNumber` (1, 2, 3, ...), `PreviousHash` (`"GENESIS"` for seq 1, else prior incident's `EvidenceIntegrityHash`), and `EvidenceIntegrityHash = HMAC-SHA256(key, canonical_payload_including_seq_and_prev_hash)`.
   - `VerifyChain` validates: monotonic sequence without gaps/reordering, `PreviousHash` linkage, and HMAC recomputation for every row.
3. **External Signed Checkpoint (`C:\ProgramData\SysGuard\Vault\chain_anchor.manifest`):**
   - Stores JSON `{ HighestSequenceNumber, LatestIncidentHash, TotalIncidents, UpdatedAtUtc, AnchorSignature }` where `AnchorSignature = HMAC-SHA256(key, manifest_fields)`.
   - Protects against **trailing record deletion** (`CHAIN_SUFFIX_DELETION_DETECTED`), **full database wipe/rollback** (`DATABASE_WIPED_OR_ROLLED_BACK`), **anchor tampering** (`ANCHOR_SIGNATURE_INVALID`), and **missing anchor** (`ANCHOR_MISSING_FOR_NON_EMPTY_CHAIN`).

### Confirmed Integrity Defects & Threat-Model Boundaries
1. **Legitimate Delete Endpoints Break the Chain (`VaultController.cs:452–497`):** `DELETE /api/vault/{id}` and `DELETE /api/vault/clear-all` delete rows from SQLite without re-chaining or resetting `chain_anchor.manifest`, causing subsequent `GET /api/vault/verify-chain` calls to report tampering!
2. **Race Condition on Concurrent Elevated Launches (`ProcessMonitorService.cs:496–526`):** Reads `lastIncident` ordered by `Timestamp` (instead of `SequenceNumber`) and computes `SequenceNumber` without a DB transaction or lock, risking duplicate sequence numbers or broken `PreviousHash`.
3. **Media Files Not Hashed Into Incident Signature:** `ComputeIncidentSignature` signs metadata paths (`ScreenshotPath`, `WebcamPath`, `AudioPath`), **not the SHA-256 bytes of the PNG/JPEG/WAV files on disk** — an attacker can replace `screen_*.png` on disk without invalidating `EvidenceIntegrityHash`!
4. **Local Admin / Same-User Boundary (Expected DPAPI Limitation):** Because `vault_hmac.key` uses `DataProtectionScope.CurrentUser` on the same host, an attacker with code execution as the **same user** or **Local Administrator / SYSTEM** can call `CryptUnprotectData`, extract the raw HMAC key, and re-sign both SQLite and `chain_anchor.manifest`. Only off-host WORM/append-only remote logging or TPM/HSM-backed asymmetric signing prevents same-user/admin forgery.

---

## 17. Testing and Verification

### Live Execution Status During This Audit
- **Execution in this Read-Only Audit:** **`NOT RUN`** (zero commands modifying state or invoking test runners were executed, per strict read-only rules).
- **Pre-Existing TRX Artifacts Inspected (Read-Only):**
  - `tests/SysGuard.Tests/TestResults/SysGuard_UnitTests.trx` — Executed `2026-12-01T00:47:52+05:00` to `00:48:08+05:00`: **`98/98 Passed` (`0 Failed`, `0 Skipped`)**.
  - `tests/SysGuard.Tests/TestResults/SysGuard_Benchmarks.trx` — Executed `2026-12-01T00:48:11+05:00` to `00:48:18+05:00`: **`3/3 Passed` (`0 Failed`, `0 Skipped`)**.

### Complete Test Suite Inventory (`8` Classes, `62` Test Methods, `101` Expanded xUnit Cases)
| Test File | Category | Methods (`[Fact]`/`[Theory]`) | Expanded Cases | Production Code Tested | Key Coverage Gaps & Test Caveats |
|---|---|---|---|---|---|
| `ApiSecurityTests.cs` | `Unit` | `6` (`5` Fact, `1` Theory) | `9` | `LocalApiSecurityManager` | Mutates real `%ProgramData%\SysGuard\Security\session.token`; DACL test silently passes if file absent; zero ASP.NET middleware/CORS/WS tests. |
| `BenchmarkTests.cs` | `Benchmark` | `3` (`3` Fact) | `3` | `LolBinInspector`, `VaultController.ComputeIncidentSignature`, `Win32PeripheralApi.AnalyzeKeyboardDevice` | Microbenchmarks only (`1.12 μs`, `68.76 μs`, `47.05 μs` in Dec 1 TRX); not proof of detection accuracy. |
| `EvidenceVaultTests.cs` | `Unit` | `13` (`13` Fact) | `13` | `VaultController.ComputeIncidentSignature` & `VerifyChain`, `VaultStorageManager` | Strong adversarial chain/anchor tamper tests (modify, mid-delete, reorder, trailing-delete, DB wipe, anchor forge/delete); does not test concurrent `ProcessMonitorService` inserts or `DELETE /api/vault/{id}` anchor drift. |
| `LolBinInspectorTests.cs` | `Unit` | `8` (`6` Fact, `2` Theory) | `12` | `LolBinInspector.Inspect` | Covers 6 LOLBins + benign + 30k-char truncation; does not test `wscript`/`cscript`, `rundll32` unsigned DLL check, or evasion bypasses. |
| `PeripheralSecurityTests.cs` | `Unit` | `9` (`6` Fact, `3` Theory) | `21` | `Win32PeripheralApi.AnalyzeKeyboardDevice` & `RecordKeystrokeSample` | Thorough VID/PID + timing heuristic tests (human, fast human, barcode, jitter evasion); tests `RecordKeystrokeSample` in isolation even though no runtime service calls it! |
| `ProcessSafetyTests.cs` | `Unit` | `4` (`2` Fact, `2` Theory) | `16` | `Win32TrustedBaseline.IsCriticalWindowsProcess`, `Win32ProcessApi.RevalidateProcess` & `SafeKillProcess` | Does NOT test masquerading critical names (e.g., `C:\Temp\svchost.exe`), which would expose the `IsCriticalWindowsProcess` dead-code bug. |
| `RansomwareCanaryTests.cs` | `Unit` | `11` (`9` Fact, `2` Theory) | `18` | `RansomwareCanaryService` integrity & attribution helpers | Tests SHA-256 tamper/delete/rename & benign attribution exclusions; does not test live `FileSystemWatcher` race or multi-handle `RestartManager` index > 0. |
| `SignatureVerificationTests.cs` | `Unit` | `8` (`7` Fact, `1` Theory) | `9` | `Win32SignatureApi.VerifyFile` & `CheckWinVerifyTrust` | Tests embedded-signed, catalog-signed (`notepad.exe`/`cmd.exe`), unsigned, tampered embedded/catalog, missing catalog, untrusted/expired cert, and `WTD_STATEACTION_CLOSE`; does not test stale `_sigCache` or Microsoft-name spoofing. |

### Completely Untested Components (0 Automated Tests)
- All **8 HTTP Controllers** (no `WebApplicationFactory` integration tests for routing, auth middleware, CORS, or WebSockets).
- **6 of 7 Background Services** (`ProcessMonitorService`, `NetworkMonitorService`, `SpywareDetectorService`, `PersistenceMonitorService`, `StealerProtectionService`, `PeripheralSecurityService`).
- **8 Native Modules** (`Win32DaclApi`, `Win32DnsApi`, `Win32FirewallApi`, `Win32HookApi`, `Win32MemoryScannerApi`, `Win32NetworkApi`, `Win32PersistenceApi`, `Win32RestartManagerApi`, `Win32SecurityApi`, `GeoIpService`).
- **All 5 Forensics Capture/Dispatch Services** (`ScreenCaptureService`, `WebcamCaptureService`, `AudioRecordingService`, `DiscordAlertDispatcher`).
- **100% of Frontend** (0 unit, component, or E2E tests).

---

## 18. Build and Deployment

### Build Configuration
- **Backend:** `dotnet publish backend/SysGuard.Backend.csproj -c Release -r win-x64 --self-contained false -o backend/publish` (framework-dependent `.NET 10` Windows x64 binary).
- **Frontend:** `npm run build` in `frontend/` runs `tsc -b && vite build` outputting static bundle to `frontend/dist/`, which `Run-SysGuard.ps1` copies into `backend/publish/wwwroot/`.
- **Production Self-Hosting:** `Program.cs` serves `wwwroot/` directly on `http://127.0.0.1:5050` with SPA fallback (`index.html`), eliminating Node.js/Vite at runtime.

### All 5 Launcher Scripts
| Script | Mode | Behavior |
|---|---|---|
| `Start-SysGuard-Expo.bat` | Production (Expo) | Checks admin privilege (`net session`); self-elevates via PowerShell `Start-Process -Verb RunAs` if needed; runs `Run-SysGuard.ps1`. |
| `Run-SysGuard.ps1` | Production (Expo) | Ensures `.NET 10` & build artifacts exist (builds frontend `dist/` -> copies to `backend/publish/wwwroot/`, publishes backend if needed), starts `SysGuard.Backend.exe`, polls `http://127.0.0.1:5050`, and opens default browser to `http://127.0.0.1:5050`. |
| `start-all.ps1` | Development | Opens two terminals running `run-backend.bat` and `run-frontend.bat`. |
| `run-backend.bat` | Development | Runs `dotnet run` in `backend/` on `:5050`. |
| `run-frontend.bat` | Development | Runs `npm run dev` in `frontend/` on `:5173` (Vite proxies `/api` and `/ws` to `http://127.0.0.1:5050`). |

### Offline vs. Online Runtime Behavior
- **Offline:** Process monitoring, LOLBin inspection, Authenticode verification (cache-only), persistence auditing, memory scanning, ransomware canaries, stealer traps, peripheral monitoring, SQLite storage, and local SPA serving all operate fully offline. `GeoIpService` trips its 60-second circuit breaker on failure and falls back to `"External Remote"` / Faisalabad host defaults.
- **Online:** `GeoIpService` automatically sends plaintext HTTP requests to `http://ip-api.com/json/` and `http://ip-api.com/batch`; `DiscordAlertDispatcher` sends HTTPS multipart webhooks if `DiscordWebhookUrl` is configured and `EnableDiscordAlerts == true`.

---

## 19. Architecture Diagrams

### Diagram 1: Complete System Architecture
```mermaid
flowchart TD
    Browser["Local Browser SPA (React 19.3 + Vite 8 + Tailwind 3.4)"]
    subgraph Host["Windows x64 Endpoint (127.0.0.1:5050)"]
        Kestrel["ASP.NET Core Kestrel + Auth/CORS/SPA Middleware"]
        Controllers["8 REST API Controllers + Minimal Endpoints"]
        WSHub["TelemetryWebSocketHub (/ws/telemetry)"]
        BgServices["7 Background Hosted Services"]
        Native["14 Windows Native & Rule Modules"]
        Forensics["5 Forensics Services (GDI+, OpenCV, NAudio, Vault, Discord)"]
        SQLite["SQLite WAL DB (C:/ProgramData/SysGuard/sysguard.db)"]
        VaultFS["Vault Dir (PNG/JPG/WAV + vault_hmac.key + chain_anchor.manifest)"]
        TokenFS["DACL-Hardened session.token"]
        WinOS["Windows OS (WMI, Win32 APIs, Registry, WinVerifyTrust, netsh, schtasks)"]
    end
    IpApi["External: http://ip-api.com (Plaintext HTTP GeoIP)"]
    Discord["External: Configured Discord Webhook (HTTPS)"]

    Browser -->|"HTTP REST + X-SysGuard-Token"| Kestrel
    Browser <-->|"WebSocket (?token=)"| WSHub
    Kestrel --> Controllers
    Kestrel --> WSHub
    Kestrel --> TokenFS
    Controllers --> BgServices
    Controllers --> Native
    Controllers --> SQLite
    Controllers --> VaultFS
    BgServices --> Native
    BgServices --> Forensics
    BgServices --> SQLite
    BgServices --> WSHub
    Native --> WinOS
    Forensics --> VaultFS
    Native -->|"GeoIpService Batch"| IpApi
    Forensics -->|"DiscordAlertDispatcher"| Discord
```

### Diagram 2: Backend Service Architecture
```mermaid
flowchart LR
    Program["Program.cs (DI Container & Startup)"]
    subgraph Hosted["7 Singleton BackgroundServices"]
        PM["ProcessMonitorService (WMI / 350ms Poll)"]
        NM["NetworkMonitorService (4s Loop)"]
        SD["SpywareDetectorService (12s Loop)"]
        PERS["PersistenceMonitorService (15s Loop / 60s Cache)"]
        RC["RansomwareCanaryService (FSW + 10s SHA-256)"]
        SP["StealerProtectionService (FSW Browser DBs)"]
        PER["PeripheralSecurityService (1.5s Loop)"]
    end
    subgraph Shared["Shared Singletons"]
        Hub["TelemetryWebSocketHub"]
        Vault["VaultStorageManager (DPAPI + Anchor)"]
        Geo["GeoIpService"]
        Auth["LocalApiSecurityManager"]
        Media["Screen / Webcam / Audio / Discord"]
    end
    DB["SysGuardDbContext (Scoped SQLite)"]

    Program --> Hosted
    Program --> Shared
    PM --> Media
    PM --> Vault
    PM --> DB
    PM --> Hub
    NM --> Hub
    SD --> DB
    SD --> Hub
    PERS --> DB
    PERS --> Hub
    RC --> DB
    RC --> Hub
    SP --> DB
    SP --> Hub
    PER --> DB
    PER --> Hub
```

### Diagram 3: Frontend-to-Backend Request Flow
```mermaid
sequenceDiagram
    participant UI as React View Component
    participant Api as api.ts (Axios Client)
    participant MW as Program.cs Auth Middleware
    participant Ctrl as ASP.NET Controller
    participant Svc as Native / Service / EF Core

    UI->>Api: Trigger action (e.g. killProcess / getProcesses)
    alt First request (no sessionToken yet)
        Api->>MW: GET /api/auth/token (Origin + Sec-Fetch-Site)
        MW-->>Api: 200 OK { token, mode }
    end
    Api->>MW: HTTP Request + X-SysGuard-Token header
    alt Method is GET / HEAD / OPTIONS
        MW->>Ctrl: Forward (Auth Exempt!)
    else Method is POST / PUT / DELETE
        MW->>MW: LocalApiSecurityManager.ValidateToken (FixedTimeEquals)
        alt Valid Token
            MW->>Ctrl: Forward request
        else Invalid or Missing Token
            MW-->>Api: 401 Unauthorized
        end
    end
    Ctrl->>Svc: Query Win32 / SQLite / Background Service
    Svc-->>Ctrl: Result / Enforcement Outcome
    Ctrl-->>Api: JSON Response
    Api-->>UI: Update React state / Show Toast
```

### Diagram 4: Security Event Lifecycle
```mermaid
flowchart TD
    Signal["OS Signal (WMI Process / FSW / Win32 Poll)"]
    Classify["Deterministic Classifier (LolBin / Signature / Memory / Entropy / VID-PID)"]
    ModeCheck{"OperationalMode & Service Guard"}
    AlertOnly["MonitorOnly: Alert & Log Only"]
    Enforce["Protected / Strict: Suspend or SafeKillProcess"]
    BypassNote["Note: SpywareDetector & StealerProtection bypass ModeCheck"]
    LogDB["Write SecurityEventRecord (Write-Only Table)"]
    Broadcast["TelemetryWebSocketHub.BroadcastAsync"]
    UIModal["React Toast / ThreatWarningModal"]
    UserAct["User Action: Kill / Suspend / Resume / Whitelist"]

    Signal --> Classify
    Classify --> ModeCheck
    ModeCheck -->|"MonitorOnly"| AlertOnly
    ModeCheck -->|"Protected / Strict"| Enforce
    Classify -.->|"Confirmed Bug"| BypassNote
    BypassNote --> Enforce
    AlertOnly --> LogDB
    Enforce --> LogDB
    LogDB --> Broadcast
    Broadcast --> UIModal
    UIModal --> UserAct
```

### Diagram 5: Forensic Evidence Lifecycle
```mermaid
flowchart TD
    Trigger["Non-Whitelisted Elevated .exe Launch OR POST /api/settings/test-alert"]
    Screen["ScreenCaptureService (GDI+ PNG, default ON)"]
    Webcam["WebcamCaptureService (OpenCV JPEG, default OFF)"]
    Audio["AudioRecordingService (NAudio 10s Async WAV, default OFF)"]
    Files["Plaintext Media in C:/ProgramData/SysGuard/Vault/"]
    Key["VaultStorageManager: DPAPI Unprotect(vault_hmac.key)"]
    Chain["Compute SequenceNumber + PreviousHash + HMAC-SHA256"]
    SaveDB["Insert IncidentRecord into SQLite"]
    Anchor["Sign & Write chain_anchor.manifest"]
    Notify["Optional DiscordAlertDispatcher (Embed + PNG + JPG)"]
    WS["Broadcast ADMIN_ALERT (and later AUDIO_READY)"]
    Verify["GET /api/vault/verify-chain (Validate Chain + Anchor)"]

    Trigger --> Screen
    Trigger --> Webcam
    Trigger --> Audio
    Screen --> Files
    Webcam --> Files
    Audio --> Files
    Key --> Chain
    Files --> Chain
    Chain --> SaveDB
    SaveDB --> Anchor
    SaveDB --> Notify
    SaveDB --> WS
    Anchor --> Verify
    SaveDB --> Verify
```

### Diagram 6: Authentication Flow
```mermaid
sequenceDiagram
    participant Boot as Backend Startup
    participant Disk as session.token (DACL Protected)
    participant SPA as React Browser SPA
    participant Local as Any Local Process (Loopback)
    participant API as Kestrel 127.0.0.1:5050

    Boot->>Disk: Generate 256-bit token & set strict file ACL
    SPA->>API: GET /api/auth/token (Origin=127.0.0.1:5050, Sec-Fetch-Site=same-origin)
    API-->>SPA: 200 OK { token } (Cache-Control: no-store)
    SPA->>API: POST /api/... (Header: X-SysGuard-Token)
    API-->>SPA: 200 OK (FixedTimeEquals matched)
    SPA->>API: WS /ws/telemetry?token=...
    API-->>SPA: 101 Switching Protocols
    Note over Local,API: Confirmed Trust-Boundary Gap
    Local->>API: GET /api/settings or /api/vault (No headers)
    API-->>Local: 200 OK (GET exempt from token auth)
    Local->>API: GET /api/auth/token (No Origin / Sec-Fetch-Site headers)
    API-->>Local: 200 OK { token } (Bypasses session.token DACL)
```

### Diagram 7: WebSocket Telemetry Flow
```mermaid
sequenceDiagram
    participant Hook as useTelemetryWs.ts
    participant Endpoint as Program.cs (/ws/telemetry)
    participant Hub as TelemetryWebSocketHub
    participant Workers as 7 Background Services
    participant App as App.tsx State & Modals

    Hook->>Endpoint: Connect ws://host/ws/telemetry?token=<sessionToken>
    Endpoint->>Endpoint: ValidateToken(token)
    alt Valid Token
        Endpoint->>Hub: HandleConnectionAsync(socket)
        Hub->>Hub: Add socket to ConcurrentDictionary
        Workers->>Hub: BroadcastAsync(TelemetryMessage)
        Hub-->>Hook: JSON frame { type, timestamp, payload }
        Hook-->>App: onMessage callback -> switch(msg.type)
        App->>App: Update state / Toast / ThreatWarningModal
    else Invalid Token
        Endpoint-->>Hook: 401 Unauthorized
        Hook->>Hook: onclose -> setTimeout(3000ms) reconnect loop
    end
```

### Diagram 8: Application Startup & Shutdown
```mermaid
flowchart TD
    Start["Launch: Start-SysGuard-Expo.bat -> Run-SysGuard.ps1 -> SysGuard.Backend.exe"]
    Hardening["Win32DaclApi.ProtectCurrentProcess + EnableSeDebugPrivilege + SecureVaultDirectory"]
    DI["Build WebApplication (Kestrel 127.0.0.1:5050, SQLite, 7 Hosted Services)"]
    DBInit["EnsureCreated + WAL PRAGMAs + Raw ALTER TABLE + Load OperationalMode"]
    TokenInit["LocalApiSecurityManager generates 256-bit token -> session.token"]
    SPAHost["Locate wwwroot/ or frontend/dist -> Enable Static Files + SPA Fallback"]
    Running["Run 7 Background Workers + Serve REST/WS/SPA"]
    ShutdownTrig["Shutdown Trigger: Ctrl+C OR POST /api/shutdown (Authenticated)"]
    Graceful["IHostApplicationLifetime.StopApplication -> Dispose Workers, FSWs, WMI, WebSockets"]

    Start --> Hardening
    Hardening --> DI
    DI --> DBInit
    DBInit --> TokenInit
    TokenInit --> SPAHost
    SPAHost --> Running
    Running --> ShutdownTrig
    ShutdownTrig --> Graceful
```

---

## 20. Feature Implementation Matrix

Statuses adhere strictly to observed source code (live test execution in this audit was `NOT RUN`; pre-existing Dec 1 TRX artifacts are noted where applicable).

| Feature / Capability | Status | Evidence & Technical Nuance |
|---|---|---|
| Process Monitoring (WMI + 350ms Poll Fallback) | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `ProcessMonitorService.cs`. Works without kernel driver; 350ms un-elevated poll misses short-lived processes. |
| ETW Process & Threat Telemetry | `NOT IMPLEMENTED` | `TraceEvent 4.0.0` installed in `.csproj`, zero ETW code exists. |
| LOLBin Command-Line Inspection (7 Binaries) | `IMPLEMENTED AND VERIFIED` | `LolBinInspector.cs` + `LolBinInspectorTests.cs` (12 cases in Dec 1 TRX). Has truncation/rename evasion gaps. |
| Authenticode Embedded + Windows Catalog Verification | `IMPLEMENTED AND VERIFIED` | `Win32SignatureApi.cs` + `SignatureVerificationTests.cs` (9 cases in Dec 1 TRX). Has stale cache, revocation flag bug, and Microsoft-substring spoof risk. |
| Critical Process Guard & PID Revalidation | `PARTIALLY IMPLEMENTED` | `Win32TrustedBaseline.cs`, `Win32ProcessApi.cs` + `ProcessSafetyTests.cs` (16 cases). `IsCriticalWindowsProcess` has unreachable path check; `RevalidateProcess` skips `expectedPath`. |
| Persistence Auditing (5 Categories + LOLBin Payload Inspect) | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `Win32PersistenceApi.cs`, `PersistenceMonitorService.cs`. 0 automated tests; English-only `schtasks` CSV parser; misses WMI `ActiveScriptEventConsumer`. |
| Persistence Entry Deletion & Rollback Backup | `PARTIALLY IMPLEMENTED` | `Win32PersistenceApi.cs:830–1068`. Contains WQL/arg injection, arbitrary file/registry delete risks, and non-restorable JSON backups. |
| Active IPv4 TCP/UDP Connection Monitoring | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `Win32NetworkApi.cs`, `NetworkMonitorService.cs`. IPv6 completely unimplemented; 0 automated tests. |
| GeoIP Enrichment & Global Threat Map | `PARTIALLY IMPLEMENTED` | `GeoIpService.cs`, `GlobalMapView.tsx`. Plaintext HTTP `ip-api.com`, hardcoded developer IP/city, fake 6-node demo fallback when 0 matches. |
| Windows DNS Cache & DGA Entropy Analysis | `PARTIALLY IMPLEMENTED` | `Win32DnsApi.cs`. Leaks unmanaged memory (`DnsFree` missing), `EndsWith` domain whitelist bypass, hyphen bypass. |
| Host Firewall IP / App Blocking (`netsh`) | `PARTIALLY IMPLEMENTED` | `Win32FirewallApi.cs`, `NetworkController.cs`. Works for IP/App, but vulnerable to argument injection; "Block Domain" UI button fails. |
| Active TCP Socket Termination (`SetTcpEntry`) | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `Win32NetworkApi.CloseTcpConnection`, `NetworkController.cs`. Backend endpoint exists; `api.ts` wrapper is dead code (no UI button). |
| In-Memory Fileless Malware Scanner (Hollowing/RWX) | `PARTIALLY IMPLEMENTED` | `Win32MemoryScannerApi.cs`, `SpywareDetectorService.cs`. `KnownJitEngines` `.Contains()` bypass; blind to RW->RX shellcode & `MEM_MAPPED`; bypasses `OperationalMode`. |
| Keylogger Detection (Raw Input / `WH_KEYBOARD_LL`) | `STUB / PLACEHOLDER` | `Win32HookApi.ScanRawInputKeyloggers` calls self-process-only `GetRegisteredRawInputDevices` (always returns 0); no `WH_KEYBOARD_LL` hook exists. |
| Screen-Capture / DXGI / `BitBlt` Spyware Detection | `STUB / PLACEHOLDER` | `Win32HookApi.ScanScreenCaptureProcesses` only matches 26 RAT names + `%TEMP%`/`%APPDATA%` paths; zero DXGI/GDI inspection. |
| Ransomware Canary Honeypots + SHA-256 Reconciliation | `IMPLEMENTED AND VERIFIED` | `RansomwareCanaryService.cs` + `RansomwareCanaryTests.cs` (18 cases in Dec 1 TRX). `RestartManager` only inspects PID index 0; `TestingLabModal TC-08` calls wrong endpoint. |
| Browser Credential Infostealer Traps | `PARTIALLY IMPLEMENTED` | `StealerProtectionService.cs`. `FileSystemWatcher` misses read-only (`OpenRead`) theft; ignores `OperationalMode` and `RevalidateProcess`. |
| BadUSB Hardware VID/PID Classification | `IMPLEMENTED AND VERIFIED` | `Win32PeripheralApi.AnalyzeKeyboardDevice` + `PeripheralSecurityTests.cs`. `IsSuspiciousMicrocontroller` field is dead (`false`). |
| BadUSB Live Keystroke Burst Detection (`<18ms`) | `PARTIALLY IMPLEMENTED` | `Win32PeripheralApi.RecordKeystrokeSample` is implemented & unit-tested, but **never wired to any live OS keyboard hook** (only runs via simulation endpoint). |
| Webcam & Microphone Active ConsentStore Monitoring | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `Win32PeripheralApi.GetActivePrivacyDevices`. Reads HKCU ConsentStore only; stale entries possible after app crashes. |
| Clipboard Secret Detection & Auto-Clear | `PARTIALLY IMPLEMENTED` | `Win32PeripheralApi.AnalyzeClipboardContent`. High BIP39 false positives, leaks 3 seed words in snippet, misses `sk-proj-` & Win+V history. |
| Forensic Media Capture (Screen / Webcam / Audio) | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `ScreenCaptureService`, `WebcamCaptureService`, `AudioRecordingService`. Plaintext files, weak Vault ACLs, `test-alert` bypasses `EnableScreenCapture=false`. |
| Tamper-Evident Evidence Chain + Signed Anchor | `IMPLEMENTED AND VERIFIED` | `VaultStorageManager.cs`, `VaultController.cs` + `EvidenceVaultTests.cs` (13 cases in Dec 1 TRX). Delete endpoints drift anchor; concurrent race in `ProcessMonitorService`; media bytes not hashed. |
| Local API Token Auth & WebSocket Auth | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `LocalApiSecurityManager.cs`, `Program.cs` + `ApiSecurityTests.cs` (9 cases). `GET` routes exempt; non-browser local clients can fetch `/api/auth/token`. |
| Production SPA Self-Hosting (`127.0.0.1:5050`) | `IMPLEMENTED BUT NOT FULLY VERIFIED` | `Program.cs`, `Run-SysGuard.ps1`, `Start-SysGuard-Expo.bat`. Serves compiled `wwwroot/` without Vite. |
| AI / ML / LLM Detection or Triage | `NOT IMPLEMENTED` | Zero AI/ML/LLM code, models, or API integrations exist anywhere in the codebase. |

---

## 21. Security Audit Findings

All findings below are **CONFIRMED** directly in inspected source files.

| ID | Severity | File & Line(s) | Class / Method | Confirmed Technical Finding |
|---|---|---|---|---|
| `SEC-01` | **Critical** | `Win32FirewallApi.cs:15,19,45,68,72` | `Win32FirewallApi.BlockRemoteIp` / `BlockExecutable` / `RemoveRule` | **Command-Line Argument Injection:** Unsanitized `ipAddress`, `executablePath`, and `ruleName` interpolated directly into `netsh` CLI arguments (`FileName = "netsh"` unqualified). |
| `SEC-02` | **Critical** | `Win32PersistenceApi.cs:956–982,1015,1053` | `DeleteStartupFile` / `DeleteScheduledTask` / `DeleteWmiConsumer` / `DeleteRegistryValue` | **Arbitrary File/Registry Delete, Command Injection & WQL Injection:** `DeleteStartupFile` deletes arbitrary `targetPath` or `..\` paths; `DeleteScheduledTask` interpolates `taskPath` into `schtasks.exe`; `DeleteWmiConsumer` interpolates `consumerName` into WQL; `DeleteRegistryValue` accepts arbitrary registry keys. |
| `SEC-03` | **Critical** | `Program.cs:160,193–220` | Auth Middleware & `/api/auth/token` | **Local Auth Bypass & Unauthenticated GETs:** (1) All `GET` endpoints (`/api/settings` with `DiscordWebhookUrl`, `/api/vault/*/image/*`, `/audio`, `/api/processes`) skip `X-SysGuard-Token`. (2) Non-browser local processes (including other Windows users) sending no `Origin`/`Sec-Fetch-Site` headers can `GET /api/auth/token` over `127.0.0.1:5050` and obtain full control, bypassing `session.token` DACLs. |
| `SEC-04` | **High** | `Win32SecurityApi.cs:98–153` | `SecureVaultDirectory` | **Broken Vault Directory Isolation:** Never calls `SetAccessRuleProtection(true, false)` or strips inherited `C:\ProgramData` ACEs, leaving `BUILTIN\Users` read access over plaintext screenshots, webcam photos, audio WAVs, and `sysguard.db`. |
| `SEC-05` | **High** | `StealerProtectionService.cs:276–306`, `SpywareDetectorService.cs:93–118` | `OnBrowserFileTampered` / `ExecuteAsync` | **OperationalMode & Safety Bypass:** Both services ignore `ProcessMonitorService.CurrentMode` (even `MonitorOnly`) and `RevalidateProcess`, unconditionally suspending/terminating processes (DoS / false-positive system disruption). |
| `SEC-06` | **High** | `Win32TrustedBaseline.cs:29–48`, `Win32ProcessApi.cs:514–586` | `IsCriticalWindowsProcess` / `RevalidateProcess` | **Masquerading Malware Unkillable & Path Not Revalidated:** Name-only check returns `true` before unreachable `System32` path check — malware named `svchost.exe`/`lsass.exe` in `C:\Temp` cannot be killed by `SafeKillProcess`. `RevalidateProcess` ignores `expectedPath` and fails open when creation time is null. |
| `SEC-07` | **High** | `Win32SignatureApi.cs:12,167,204–208,432,438` | `VerifyFile` / `MapWinVerifyTrustOutcome` / `CheckWinVerifyTrust` | **Signature Trust Weaknesses:** (1) Unbounded `_sigCache` keyed only by path never detects post-scan binary replacement. (2) Misplaced `WTD_REVOCATION_CHECK_NONE (0x10)` in `fdwRevocationChecks` + cache-only retrieval accepts revoked certs. (3) `"Verified_Microsoft"` matches `signer.Contains("Microsoft")` (spoofable by any cert containing `"Microsoft"`). |
| `SEC-08` | **High** | `Win32ProcessApi.cs:151,394–418` | `GetFileSha256` | **Stale SHA-256 Cache:** `_hashCache` keys only by path with no size/mtime check; overwriting a whitelisted file at the same path permanently returns the old trusted hash. |
| `SEC-09` | **High** | `Win32DnsApi.cs:120,139` | `AssessDomain` | **DNS Whitelist Substring Bypass:** Uses `domain.EndsWith(kd)` without leading dot boundary — `evilgoogle.com` or `c2microsoft.com` is classified `"Safe"`. |
| `SEC-10` | **High** | `SettingsController.cs` + `DiscordAlertDispatcher.cs` | `SaveSettings` / `SendAlertAsync` | **SSRF / Arbitrary Exfiltration Target:** `DiscordWebhookUrl` is never validated against `https://discord.com/api/webhooks/...`; any URL can receive automated POSTs of desktop screenshots, webcam frames, and full CLI arguments. |
| `SEC-11` | **Medium** | `Win32DaclApi.cs:21–46` | `ProtectCurrentProcess` | **Weak Process Self-Protection:** Deny-Everyone ACE placed at index 0 before Allow-SYSTEM; omits `WRITE_DAC`/`PROCESS_CREATE_THREAD`/`VM_OPERATION`; same-user owner still holds implicit `WRITE_DAC`. |
| `SEC-12` | **Medium** | `Win32SecurityApi.cs:73–77` | `EnableSeDebugPrivilege` | **Silent Privilege Failure:** Does not check `Marshal.GetLastWin32Error() == ERROR_NOT_ALL_ASSIGNED (1300)` after `AdjustTokenPrivileges`, falsely reporting privilege acquisition when un-elevated. |
| `SEC-13` | **Medium** | `Win32MemoryScannerApi.cs:60–68,80,107–145` | `ScanProcessMemory` | **Trivial Memory Scanner Evasions:** `KnownJitEngines` `.Contains()` matches `"cmd"`, `"code"`, `"amd"`, `"node"` inside any filename; blind to RW->RX shellcode, stomped MZ headers, `MEM_MAPPED`/`MEM_IMAGE`, and VA > 8 TB. |
| `SEC-14` | **Medium** | `VaultController.cs:452–497`, `ProcessMonitorService.cs:496–526` | `DeleteIncident` / `ClearAll` / `HandleElevatedProcess` | **Forensic Chain Drift & Race Condition:** Delete endpoints orphan `chain_anchor.manifest` (breaking `verify-chain`); concurrent elevated launches race on `SequenceNumber` and order by `Timestamp`; media file bytes on disk are not covered by `EvidenceIntegrityHash`. |
| `SEC-15` | **Medium** | `Win32HookApi.cs:48–100`, `Win32PeripheralApi.cs:228`, `StealerProtectionService.cs` | Keylogger / BadUSB / Stealer Detectors | **Detection Coverage Illusion:** Raw Input keylogger scanner inspects only SysGuard itself (always 0); BadUSB timing heuristic has no live hook caller; Stealer `FileSystemWatcher` misses read-only (`OpenRead`) credential dumps. |
| `SEC-16` | **Low** | `Win32NetworkApi.cs:194,243`, `LolBinInspector.cs:33–39` | Network & LOLBin Scanners | **Protocol & Parser Blind Spots:** IPv6 completely ignored in socket telemetry; LOLBin truncated at 16,384 chars and matched solely by filename. |

---

## 22. Privacy and Safety Findings

1. **Silent Desktop Capture Enabled by Default (`EnableScreenCapture = true`):** Every non-whitelisted elevated `.exe` launch silently saves a full-screen plaintext PNG to `C:\ProgramData\SysGuard\Vault\` without per-capture notification or opt-in consent.
2. **Toggle Ignored in Test Alert (`SettingsController.cs:184`):** `POST /api/settings/test-alert` captures the user's live desktop even when `EnableScreenCapture` is explicitly toggled `false`.
3. **Plaintext Forensic Storage & Weak Multi-User ACLs:** Unencrypted screenshots, webcam photos, 10-second microphone WAV recordings, command lines (potentially containing tokens/passwords), and `DiscordWebhookUrl` sit in `C:\ProgramData\SysGuard\` with inherited `BUILTIN\Users` read permissions.
4. **Automatic Plaintext External Telemetry (`GeoIpService.cs:81,175`):** Every external TCP peer IP—plus accidentally unfiltered CGNAT (`100.64.0.0/10`), IPv6 ULA, and multicast addresses—is transmitted in plaintext HTTP to `http://ip-api.com/batch` with no opt-out toggle.
5. **Hardcoded Developer Location/IP (`GeoIpService.cs:43–50`, `GlobalMapView.tsx`):** Hardcodes `103.166.151.33`, `Faisalabad`, `Pakistan`, `McSOL Pvt Ltd`, and `Asia/Karachi` as default/fallback host geolocation.
6. **Clipboard Seed Phrase Entropy Leak (`Win32PeripheralApi.cs:499`):** `MaskedSnippet` reveals 3 of 12 BIP39 words (`words[0]`, `words[1]`, `words[^1]`) in telemetry/UI alerts and false-positives on ordinary 12/24-word English sentences.
7. **Unsafe Automated Process Termination:** `SpywareDetectorService` and `StealerProtectionService` can suspend or kill legitimate user applications even when the operator selects `MonitorOnly` mode, and `Win32RestartManagerApi` only inspects index `0` of locking handles.

---

## 23. Performance and Reliability

### Previously Verified Memory Profile (Prior Release Audit — Not Re-Executed in This Read-Only Audit)
- Prior engineering benchmarks on `SysGuard.Backend.exe` (with `ServerGarbageCollection=false`, SQLite `cache_size=-2000`, and without artificial `EmptyWorkingSet` trimming) measured:
  - **Sustained Working Set:** `128.5 – 133.4 MB`
  - **Observed Peak Working Set:** `136.07 MB` (above the original `< 120 MB` target; `120 MB` target was formally recorded as **not met without unsafe artificial trimming**).
- Pre-existing microbenchmark TRX (`2026-12-01`):
  - Peripheral hardware classification: `1.12 μs/op` (`895,993 ops/sec`)
  - LOLBin inspector: `47.05 μs/op` (`21,256 ops/sec`)
  - Cryptographic incident HMAC: `68.76 μs/op` (`14,543 ops/sec`)

### Confirmed Runtime Reliability & Resource Bugs Found in This Audit
1. **Continuous Unmanaged Memory Leak (`Win32DnsApi.cs:66–86`):** `DnsGetCacheDataTable` heap allocations are never freed via `DnsFree`. With `NetworkView` polling `/api/network/dns-cache` every 6 seconds, native memory leaks indefinitely during prolonged UI sessions.
2. **Unbounded In-Memory Caches:** `Win32SignatureApi._sigCache`, `Win32ProcessApi._hashCache`, and `GeoIpService._cache` have zero eviction, max-size cap, or TTL.
3. **Global I/O Lock Contention (`Win32ProcessApi.cs:399–417`):** `_hashLock` is held across synchronous disk reads and SHA-256 streaming, serializing concurrent process lookups.
4. **Subprocess Pipe Deadlock Risk (`Win32FirewallApi.cs:101–105`, `Win32PersistenceApi.cs:1029–1031`):** Synchronously reads `StandardOutput.ReadToEnd()` before `StandardError.ReadToEnd()` and before `WaitForExit`, risking deadlock if stderr buffer fills; throws `InvalidOperationException` on `ExitCode` if `WaitForExit` times out.
5. **Unbounded Database Growth:** `SecurityEvents` has zero retention/pruning and grows forever across 13 write sites.
6. **Frontend Resource & Stability Bugs:**
   - Duplicate WebSocket connections under React 19 `<StrictMode>` (`useTelemetryWs.ts`).
   - `GlobalMapView` re-initializes canvas animations on every 4s connection poll and pan/zoom event.
   - `Win32PersistenceApi.ResolveShortcutTarget` leaks COM RCWs (`WScript.Shell`), and `Win32SignatureApi.FindProcessesLoadingModule` leaks undisposed `Process` objects on early loop break.
   - `Math.Abs(str.GetHashCode())` in `Win32FirewallApi` and `Win32PersistenceApi` can throw `OverflowException` on `int.MinValue` and produces unstable IDs across restarts.

---

## 24. Known Limitations

1. **User-Mode Only:** No kernel driver (`FltMgr`/callbacks/PPL); cannot intercept kernel rootkits, direct syscalls, PPL credential dumping, or sub-350ms processes when WMI is unavailable.
2. **Windows x64 Interactive Session Only:** Depends on x64 `MEMORY_BASIC_INFORMATION` layout, interactive desktop HWNDs, `HKCU` ConsentStore, and interactive clipboard (`OpenClipboard`); cannot run as a Session 0 Windows Service without major refactoring.
3. **Single-Host Local Architecture:** No multi-endpoint aggregation, fleet policy distribution, or immutable remote SIEM/WORM storage; a local Administrator can bypass user-mode DACLs and DPAPI `CurrentUser` keys.
4. **Deterministic Signatures Only:** No behavioral graph correlation across process trees, network flows, and persistence changes, and no ML/LLM triage engine.
5. **English Locale Coupling:** `Win32PersistenceApi` parses English `schtasks.exe /fo csv /v` headers and returns 0 tasks on non-English Windows installations.
6. **IPv4-Only Network Visibility:** All IPv6 sockets and DNS-over-HTTPS (DoH) queries are invisible.

---

## 25. CloudForge Round 2 Readiness

### Strict Separation: What Exists Today vs. Proposed Future AI / Cloud Capabilities
> **CRITICAL HONESTY STATEMENT:** **SysGuard EDR currently contains ZERO AI, ML, LLM, or cloud-managed capabilities.** All existing detections are deterministic heuristics, regexes, Shannon entropy thresholds, VID/PID tables, Authenticode checks, and file watchers. Any AI, RAG, behavioral ML, or CloudForge cloud orchestration described for Round 2 MUST be presented transparently as **proposed roadmap architecture built on top of SysGuard's existing deterministic telemetry plane**, never as already-implemented functionality.

### Readiness Assessment Across 10 Dimensions

| Dimension | Current Readiness | Evidence & Gap Assessment |
|---|---|---|
| **1. Real Local Endpoint Telemetry Foundation** | **Strong (7.5/10)** | Working .NET 10 host collecting live processes, Authenticode signatures, LOLBin cmdlines, persistence, IPv4 sockets, DNS cache, canary/stealer events, and forensic evidence over REST + WebSocket. |
| **2. Security & Stability Under Live Demo** | **Moderate (5.5/10)** | Strong Expo self-hosting & DPAPI chain verification, but must fix P0 `netsh`/`schtasks`/WQL injections, `MonitorOnly` bypasses in Spyware/Stealer, `DnsFree` leak, `TC-08` button bug, and "Block Domain" bug before technical judging. |
| **3. Honest Scope & Claim Accuracy** | **Needs Alignment (5/10)** | `README.md` currently overclaims ETW, `WH_KEYBOARD_LL`, DXGI/`BitBlt`, React 18, and strict Vault DACLs. Update docs to match verified code so judges never catch a mismatch. |
| **4. Cloud / Fleet Ingestion Readiness** | **Early (3/10)** | Local SQLite + `TelemetryMessage` JSON envelope provides clean event shapes, but lacks tenant/agent IDs, mTLS/JWT cloud auth, durable outbound event queue, and schema versioning (`TelemetryMessage` has no `schemaVersion` or `eventId`). |
| **5. Telemetry Normalization (OCSF / ECS / MITRE ATT&CK)** | **Partial (4/10)** | `LolBinInspector` already tags MITRE IDs (`T1059.001`, `T1105`, `T1218.005`, `T1197`, `T1218.010`), but `SecurityEventRecord` and `IncidentRecord` are free-form strings without unified OCSF schema or parent-child process graph IDs (`ProcessGuid`). |
| **6. Proposed Future AI Triage & Incident Explanation *(NOT YET IMPLEMENTED)*** | **Design-Ready** | High-value Round 2 addition: pipe sanitized `IncidentRecord` + `LolBinInspector` decoded payload + `VerifyFileDetailed` + process ancestry into a structured LLM copilot for plain-English alert explanation, MITRE mapping, and safe remediation playbooks (strictly human-in-the-loop). |
| **7. Proposed Future Behavioral / Anomaly ML *(NOT YET IMPLEMENTED)*** | **Design-Ready** | Could replace brittle heuristics (e.g., DNS DGA hyphen bypass, clipboard BIP39 false positives, BadUSB keystroke cadence modeling) with lightweight ONNX/local models or cloud-assisted scoring. |
| **8. Evidence Integrity & Off-Host Anchoring** | **Strong Local / Needs Cloud Anchor (7/10)** | Local DPAPI HMAC chain + `chain_anchor.manifest` already solves local tamper detection; anchoring manifest hashes to an off-host append-only ledger/CloudForge backend closes the Local Admin DPAPI trust boundary cleanly! |
| **9. Privacy & Enterprise Governance** | **Needs Hardening (4/10)** | Must default `EnableScreenCapture=false` (or require explicit consent), encrypt Vault media at rest, fix Vault ACL inheritance, enforce opt-in for external GeoIP/AI uploads, and redact secrets from command lines before any cloud/AI transmission. |
| **10. Automated Verification & CI/CD** | **Moderate (6/10)** | 101 unit/benchmark cases exist on core logic, but 0 controller/API integration tests, 0 frontend tests, and no Git repo/CI pipeline yet. |

---

## 26. Recommended Improvement Roadmap (Documentation Only — Not Implemented)

### P0 — Critical Security, Safety & Crash Fixes (Immediate)
1. **Eliminate Injections & Arbitrary Deletions:** Replace `netsh` CLI with `HNetCfg.FwPolicy2` COM/WFP (or strictly validate `IPAddress.TryParse` + `ArgumentList`); replace `schtasks.exe` CLI with Task Scheduler COM (`TaskService`) or `ArgumentList`; parameterize/escape WMI deletion; restrict `DeleteStartupFile` and `DeleteRegistryValue` strictly to allowlisted startup directories and persistence registry roots.
2. **Enforce Auth on Sensitive `GET` Endpoints & Lock Down `/api/auth/token`:** Require `X-SysGuard-Token` (or signed short-lived HttpOnly session cookie) on `/api/settings`, `/api/vault/**`, `/api/processes`, `/api/network/**`; prevent arbitrary unauthenticated loopback processes from fetching `/api/auth/token` without an explicit bootstrap secret or signed nonce.
3. **Fix `OperationalMode` & Process Safety Bypasses:** Enforce `ProcessMonitorService.CurrentMode` and `SafeKillProcess` inside `SpywareDetectorService` and `StealerProtectionService`; fix `Win32TrustedBaseline.IsCriticalWindowsProcess` so path verification actually runs; verify `expectedPath` inside `Win32ProcessApi.RevalidateProcess`.
4. **Fix Vault Directory ACLs & `DnsFree` Native Memory Leak:** Call `dSec.SetAccessRuleProtection(true, false)` in `Win32SecurityApi.SecureVaultDirectory` and explicitly purge `BUILTIN\Users`; import and call `dnsapi.dll!DnsFree` in `Win32DnsApi.GetActiveDnsCache`.
5. **Validate `DiscordWebhookUrl` & Respect `EnableScreenCapture`:** Enforce strict `https://discord.com/api/webhooks/` allowlist in `SettingsController`; honor `EnableScreenCapture` inside `TriggerTestAlert()`.

### P1 — High-Value Detection, Integrity & UX Fixes
1. **Fix Signature & Hash Caches + Revocation + Microsoft Spoofing:** Key `_sigCache` and `_hashCache` by `(path, fileLength, lastWriteTimeUtc)` with bounded LRU eviction; fix `fdwRevocationChecks` vs `dwProvFlags` in `Win32SignatureApi`; verify Microsoft Root CA thumbprint/EKU rather than `signer.Contains("Microsoft")`.
2. **Fix Forensic Chain Consistency:** Wrap `ProcessMonitorService` incident creation + anchor write in a lock/SQLite transaction ordered by `SequenceNumber`; hash actual media file bytes into `EvidenceIntegrityHash`; update/archive `chain_anchor.manifest` cleanly on authorized deletes.
3. **Fix Broken Frontend Controls & WS Contracts:** Fix `TestingLabModal TC-08` (call `simulateCanary()`), fix `NetworkView` "Block Domain" (either resolve IP or implement hosts/DNS blocking cleanly), fix `SPYWARE_ALERT`/`STEALER_BLOCKED`/`BADUSB_ALERT`/`PERSISTENCE_ALERT` payload fields, fix `useTelemetryWs` StrictMode duplicate socket & 401 token refresh, remove hardcoded developer IP/Faisalabad fallback, and surface Vault `verify-chain`/`export` buttons in `VaultView`.
4. **Fix DNS Whitelist & Clipboard Bugs:** Require leading dot boundary in `Win32DnsApi.AssessDomain`; validate BIP39 against the actual 2048-word list and never leak 3 plaintext words in `MaskedSnippet`; support `sk-proj-` tokens.

### P2 — Architecture, Observability & Testing Upgrades
1. **Expose `SecurityEvents` API & Retention Policy:** Add `GET /api/events` (paginated/filtered) and 30-day/row-cap pruning.
2. **Replace Broken/Dead Detectors or Relabel Honestly:** Either implement genuine ETW (`TraceEvent`), real `WH_KEYBOARD_LL` / Raw Input window hook feeding `RecordKeystrokeSample`, IPv6 `AF_INET6` socket tables, and WMI `ActiveScriptEventConsumer` auditing — OR update `README.md` and UI copy to reflect exact current capabilities.
3. **Add Integration & Frontend Tests:** Add ASP.NET `WebApplicationFactory` tests for auth/CORS/WS/controllers, initialize Git version control + CI workflow, and add Vitest tests for `api.ts` and `useTelemetryWs.ts`.

### P3 — CloudForge Round 2 Enhancements *(Proposed Future Capabilities)*
1. **Off-Host Forensic Anchor & OCSF Event Streaming:** Stream versioned, secret-redacted OCSF security events and `chain_anchor.manifest` digests to CloudForge for immutable remote tamper-proofing.
2. **Human-in-the-Loop AI Triage Copilot *(Proposed Future)*:** Use structured LLM analysis over correlated process/LOLBin/signature/persistence telemetry to generate plain-English incident briefs, false-positive assessments, and operator-approved containment playbooks.

---

## 27. Glossary of Important Classes and Terms

- **Authenticode / Catalog Signing (`.cat`):** Windows code-signing mechanisms verified via `wintrust.dll!WinVerifyTrust` (`WTD_CHOICE_FILE` for embedded PE signatures, `WTD_CHOICE_CATALOG` for OS files signed via Windows system catalogs).
- **`chain_anchor.manifest`:** External HMAC-SHA256 signed JSON checkpoint file maintained by `VaultStorageManager` to detect trailing database record deletion and SQLite rollback.
- **DPAPI (`ProtectedData`):** Windows Data Protection API used with `DataProtectionScope.CurrentUser` to encrypt `vault_hmac.key` at rest under the running user's profile.
- **LOLBin (`LolBinInspector`):** Living-off-the-Land Binary — legitimate Windows utilities (`powershell`, `certutil`, `mshta`, `rundll32`, `bitsadmin`, `regsvr32`, `wscript`) abused by attackers to execute payloads.
- **`LocalApiSecurityManager`:** Generates and validates the 256-bit per-session bearer token (`X-SysGuard-Token`) and writes the DACL-protected `session.token` file.
- **`OperationalMode`:** Runtime enforcement policy (`MonitorOnly`, `Protected`, `Strict`) stored in `Settings` and cached in `ProcessMonitorService.CurrentMode`.
- **PPL (Protected Process Light):** Windows kernel-enforced process protection level blocking user-mode handles (note: `Win32ProcessApi` currently mislabels any `ERROR_ACCESS_DENIED` as PPL).
- **Restart Manager (`Win32RestartManagerApi`):** Windows `rstrtmgr.dll` API used by `RansomwareCanaryService` and `StealerProtectionService` to identify a process currently holding an open handle to a tampered file.
- **`TelemetryWebSocketHub`:** Singleton WebSocket connection registry (`ConcurrentDictionary`) broadcasting `TelemetryMessage` JSON envelopes on `/ws/telemetry`.
- **`Win32TrustedBaseline`:** Static name-based `HashSet<string>` tables defining critical Windows processes, trusted vendor processes, remote admin tools, and legitimate browsers.

---

## 28. Complete Source-Code Reference Index

### Root, Config & Launch Scripts (`6` Inspected)
- `README.md` — Project overview & architecture claims (discrepancies noted in Section 2).
- `Start-SysGuard-Expo.bat`, `Run-SysGuard.ps1` — Production UAC-elevated self-hosted Expo build & launch scripts.
- `start-all.ps1`, `run-backend.bat`, `run-frontend.bat` — Development dual-terminal scripts (`:5050` + `:5173`).

### Backend (`50` Inspected — 100% of `.cs`, `.csproj`, `.json`, `.manifest`)
- **Entry & Config:** `backend/Program.cs`, `backend/SysGuard.Backend.csproj`, `backend/app.manifest`, `backend/appsettings.json`, `backend/appsettings.Development.json`, `backend/Properties/launchSettings.json`
- **Controllers (`8`):** `NetworkController.cs`, `PersistenceController.cs`, `PersonalDefenseController.cs`, `ProcessesController.cs`, `SettingsController.cs`, `SpywareController.cs`, `ThreatDefenseController.cs`, `VaultController.cs`
- **Data Layer (`6`):** `Data/SysGuardDbContext.cs`, `Entities/FirewallRuleRecord.cs`, `IncidentRecord.cs`, `ProcessWhitelistRecord.cs`, `SecurityEventRecord.cs`, `SettingRecord.cs`
- **Background Services (`7`):** `NetworkMonitorService.cs`, `PeripheralSecurityService.cs`, `PersistenceMonitorService.cs`, `ProcessMonitorService.cs`, `RansomwareCanaryService.cs`, `SpywareDetectorService.cs`, `StealerProtectionService.cs`
- **Forensics (`5`):** `AudioRecordingService.cs`, `DiscordAlertDispatcher.cs`, `ScreenCaptureService.cs`, `VaultStorageManager.cs`, `WebcamCaptureService.cs`
- **Native Integrations (`14`):** `LolBinInspector.cs`, `Win32DaclApi.cs`, `Win32DnsApi.cs`, `Win32FirewallApi.cs`, `Win32HookApi.cs`, `Win32MemoryScannerApi.cs`, `Win32NetworkApi.cs`, `Win32PeripheralApi.cs`, `Win32PersistenceApi.cs`, `Win32ProcessApi.cs`, `Win32RestartManagerApi.cs`, `Win32SecurityApi.cs`, `Win32SignatureApi.cs`, `Win32TrustedBaseline.cs`
- **Network / Security / WebSockets (`4`):** `Services/Network/GeoIpService.cs`, `Services/Security/LocalApiSecurityManager.cs`, `Services/WebSockets/TelemetryMessage.cs`, `Services/WebSockets/TelemetryWebSocketHub.cs`

### Frontend (`29` Fully Inspected + `1` Partially Inspected)
- **Config & Core (`13`):** `frontend/package.json`, `vite.config.ts`, `tailwind.config.js`, `postcss.config.js`, `index.html`, `src/main.tsx`, `src/index.css`, `src/App.css`, `src/App.tsx`, `src/types/index.ts`, `src/services/api.ts`, `src/hooks/useTelemetryWs.ts`, `src/context/ThemeContext.tsx`
- **Components (`16`):** `common/Header.tsx`, `common/LightboxModal.tsx`, `common/Sidebar.tsx`, `common/TestingLabModal.tsx`, `common/ThreatWarningModal.tsx`, `dashboard/OverviewView.tsx`, `map/GlobalMapView.tsx`, `network/NetworkView.tsx`, `peripherals/PeripheralsView.tsx`, `persistence/PersistenceView.tsx`, `processes/ProcessesView.tsx`, `spyware/SpywareView.tsx`, `stealer/StealerTrapsView.tsx`, `vault/AudioPlayer.tsx`, `vault/SettingsModal.tsx`, `vault/VaultView.tsx`
- **Static Dataset (`1`, Partially Inspected):** `src/components/map/worldGeoData.ts` (137,191 bytes; 286 Natural Earth country polygons).

### Tests & Pre-Existing Test Artifacts (`11` Inspected)
- **Project & Test Classes (`9`):** `tests/SysGuard.Tests/SysGuard.Tests.csproj`, `ApiSecurityTests.cs`, `BenchmarkTests.cs`, `EvidenceVaultTests.cs`, `LolBinInspectorTests.cs`, `PeripheralSecurityTests.cs`, `ProcessSafetyTests.cs`, `RansomwareCanaryTests.cs`, `SignatureVerificationTests.cs`
- **Pre-Existing TRX Logs (`2`, Read-Only):** `TestResults/SysGuard_UnitTests.trx`, `TestResults/SysGuard_Benchmarks.trx`

### Uninspected Non-Logic Files & Excluded Directories
- **Uninspected Files (`16`):** `.vscode/settings.json`, `run.log` (runtime log), `backend/SysGuard.Backend.http`, `frontend/.gitignore`, `frontend/.oxlintrc.json`, `frontend/.vscode/settings.json`, `frontend/package-lock.json`, `frontend/README.md`, `frontend/tsconfig.json`, `frontend/tsconfig.app.json`, `frontend/tsconfig.node.json`, `frontend/public/favicon.svg`, `frontend/public/icons.svg`, `frontend/src/assets/hero.png`, `frontend/src/assets/react.svg`, `frontend/src/assets/vite.svg`.
- **Excluded Generated Directories:** `backend/bin/`, `backend/obj/`, `backend/publish/`, `frontend/node_modules/`, `frontend/dist/`, `tests/SysGuard.Tests/bin/`, `tests/SysGuard.Tests/obj/`.

---

## 29. Unresolved Questions and Items Requiring Manual Verification

1. **Live Runtime Behavior & Current Build Parity:** Because this was a strict read-only audit, neither `dotnet build`/`dotnet test` nor `npm run build` was executed. Verify that the pre-built `backend/publish/` binary and `backend/publish/wwwroot/` assets match the exact current source tree before any live demo.
2. **Host Database & Vault State (`C:\ProgramData\SysGuard\`):** The live host SQLite database (`sysguard.db`), existing `chain_anchor.manifest`, `vault_hmac.key`, and `Settings` rows (e.g., whether a `DiscordWebhookUrl` is currently stored) were intentionally not inspected or modified.
3. **Interactive Elevated vs. Non-Elevated Behavior:** Verify on the target demo machine whether `Start-SysGuard-Expo.bat` runs elevated (activating WMI process traces, `SeDebugPrivilege`, WMI `root\subscription` reads, and `netsh` rules) vs. standard user mode (falling back to 350ms polling and losing firewall/WMI capabilities).
4. **Hardware-Dependent Peripherals:** Live webcam capture (`OpenCvSharp4`), microphone WAV capture (`NAudio`), and real USB microcontroller HID enumeration require physical hardware verification on the presentation laptop.
5. **Version Control History:** No `.git` directory exists in `monitor/`; confirm whether the repository is mirrored in an external Git host before making P0 security edits.

---

## 30. Final Audit Conclusion

**SysGuard EDR** is an ambitious, cleanly structured `.NET 10` + `React 19.3` local Windows security prototype with genuine engineering depth in several areas—particularly its **DPAPI-backed HMAC-SHA256 forensic hash chain with signed external anchor (`chain_anchor.manifest`)**, **embedded + Windows catalog Authenticode verification**, **deterministic LOLBin command-line analysis**, **5-category persistence auditing**, **SHA-256 ransomware canary reconciliation**, and **single-binary production self-hosting**.

At the same time, this deep line-by-line source audit exposed critical gaps between documentation/UI presentation and actual runtime code: **zero ETW or AI/ML code exists**, **Raw Input keylogger detection and DXGI/`BitBlt` screen-capture detection are non-functional/heuristic stubs**, **live BadUSB keystroke timing is unwired**, **multiple P0 security/safety bugs exist** (`netsh`/`schtasks`/WQL injections, arbitrary file/registry deletion, `GET` and loopback `/api/auth/token` auth bypasses, broken Vault ACL inheritance, `MonitorOnly` enforcement bypasses in Spyware/Stealer services, and an unmanaged `DnsGetCacheDataTable` memory leak), and **several frontend controls have integration defects or synthetic fallback displays**.

With this complete blueprint, any external reviewer or engineering team now has an exact, ground-truth map of every controller, service, native call, table, WebSocket event, UI view, test case, and defect across the entire SysGuard EDR codebase.
