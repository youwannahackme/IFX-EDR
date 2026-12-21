# SysGuard EDR — Phase 3 Detection & Capability Coverage Matrix

This matrix documents the **exact verified runtime behavior** of every SysGuard EDR capability as of Phase 3. Capabilities are categorized strictly by actual source-code implementation and test verification — never by marketing or aspirational claims.

### Legend
- **VERIFIED OPERATIONAL:** Implemented in production code and verified by automated Unit/Integration tests.
- **HEURISTIC / PARTIAL:** Operational user-mode detection with documented false-positive, bypass, or visibility boundaries.
- **OPT-IN (DISABLED BY DEFAULT):** Operational capability gated behind explicit operator consent in Settings (`false` by default).
- **NOT IMPLEMENTED (OS / USER-MODE LIMITATION):** Explicitly unsupported in user-mode Windows without a kernel driver; honestly disclosed in API, UI, and README.

---

## 1. Execution, Process & Memory Telemetry

| Capability | Classification | Underlying Mechanism | Known Limitations / Boundaries | Automated Test Coverage |
|---|---|---|---|---|
| Live Process Enumeration & Elevation Inspection | **VERIFIED OPERATIONAL** | `Process.GetProcesses()`, `OpenProcessToken` (`TokenElevationType`), `QueryFullProcessImageName` | Protected PPL/SYSTEM processes restrict handle inspection without elevation | `ProcessSafetyTests`, `Phase1SecurityRemediationTests` |
| Process Creation/Exit Tracking | **HEURISTIC / PARTIAL** | WMI `Win32_ProcessStartTrace`/`StopTrace` (when elevated) + `350ms` polling fallback | **No kernel ETW.** Without elevation, sub-350ms short-lived processes may be missed | `ProcessSafetyTests` |
| SHA-256 Binary Hashing (Bounded Cache) | **VERIFIED OPERATIONAL** | `SHA256.HashData`, bounded (`4,096`) cache validated on `(Length, LastWriteTimeUtc.Ticks)` | Locked exclusive-access binaries return empty hash until unlocked | `Phase3ReliabilityTests` |
| LOLBin & Encoded PowerShell Inspection | **VERIFIED OPERATIONAL** | `LolBinAnalyzer` (UTF-16LE `-enc` decoding, `certutil`, `mshta`, `rundll32`, `bitsadmin`) | Obfuscated novel command patterns outside rule signatures | `LolBinInspectorTests` (12/12) |
| Mode-Aware Process Enforcement (`MonitorOnly` / `DetectAndAlert` / `ActiveDefense`) | **VERIFIED OPERATIONAL** | PID reuse validation (`RevalidateProcess`) + OS process safety blocklist + `NtSuspendProcess` / `TerminateProcess` | Cannot terminate PPL/SYSTEM processes | `ProcessSafetyTests` (16/16), `Phase1SecurityRemediationTests` |
| Virtual Memory Injection Scanner | **HEURISTIC / PARTIAL** | `VirtualQueryEx` + `ReadProcessMemory` across full x64 user VA (`0x7FFFFFFFFFFF`), exact JIT base-name exclusions, `MZ`+`PE\0\0` validation, `MEM_PRIVATE` RWX, `MEM_MAPPED` PE, `MEM_IMAGE` RWX | **Never auto-kills** (requires operator confirmation). Unrecognized JIT/packers can still produce RWX warnings; requires `SeDebugPrivilege` for cross-user/elevated targets | `Phase3ReliabilityTests` |

---

## 2. Persistence & Authenticode Verification

| Capability | Classification | Underlying Mechanism | Known Limitations / Boundaries | Automated Test Coverage |
|---|---|---|---|---|
| Registry Run / RunOnce / Winlogon (`Userinit` & `Shell` comma-chained) | **VERIFIED OPERATIONAL** | Win32 Registry APIs + comma-separated binary auditing | HKLM deletion requires Administrator privileges; strict deletion allowlist enforced | `Phase1SecurityRemediationTests`, `Phase3ReliabilityTests` |
| Startup Folders (`.lnk` Shortcut Resolution) | **VERIFIED OPERATIONAL** | `WScript.Shell` COM resolution with `Marshal.FinalReleaseComObject` cleanup | Standard user cannot delete All-Users Startup items without elevation | `Phase1SecurityRemediationTests` |
| Scheduled Tasks Enumeration | **VERIFIED OPERATIONAL** | `schtasks.exe /query /fo csv /v` with locale-independent positional column fallback | 5-second timeout guard; deletion restricted to non-Microsoft allowlisted tasks | `Phase1SecurityRemediationTests` |
| WMI Persistence (`CommandLineEventConsumer` & `ActiveScriptEventConsumer`) | **VERIFIED OPERATIONAL** | `root\subscription` WMI queries with deterministic SHA-256 IDs & object disposal | Requires Administrator privileges for full `root\subscription` access | `Phase1SecurityRemediationTests` |
| Authenticode Verification (Embedded & Catalog) | **VERIFIED OPERATIONAL** | `WinVerifyTrust` (`WTD_CHOICE_FILE` + `WTD_CHOICE_CATALOG`), `WTD_REVOKE_WHOLECHAIN` + cache-only revocation, paired `WTD_STATEACTION_CLOSE`, exact X.500 RDN Microsoft publisher validation, `(Length, LastWriteTimeUtc.Ticks)` cache invalidation | Cache-only revocation (`WTD_CACHE_ONLY_URL_RETRIEVAL`) avoids network stalls but depends on cached CRL/OCSP state | `SignatureVerificationTests` (9/9), `Phase3ReliabilityTests` |

---

## 3. Network, Firewall, DNS & Geolocation

| Capability | Classification | Underlying Mechanism | Known Limitations / Boundaries | Automated Test Coverage |
|---|---|---|---|---|
| Live TCP/UDP Socket Table (IPv4 & IPv6) | **VERIFIED OPERATIONAL** | `iphlpapi.dll` (`GetExtendedTcpTable` & `GetExtendedUdpTable` for `AF_INET` and `AF_INET6`) with 3x buffer retry | Ephemeral sockets closed between polls may not appear | `Phase3ReliabilityTests` |
| Suspicious Shell Socket Flagging | **HEURISTIC / PARTIAL** | Process-name match (`powershell`, `pwsh`, `cmd`, `wscript`, `cscript`, `mshta`, `certutil`, `bitsadmin`, `rundll32`, `regsvr32`, `msiexec`, `wmic`) & Temp/Downloads path check | Legitimate admin scripts using `pwsh` or `powershell` may trigger warnings | `Phase3ReliabilityTests` |
| Active TCP Socket Termination (`SetTcpEntry`) | **HEURISTIC / PARTIAL** | `iphlpapi.dll!SetTcpEntry` (IPv4 only) | **IPv6 explicitly rejected** (Win32 `SetTcpEntry` is IPv4-only); requires Administrator | `Phase3ReliabilityTests` |
| Windows Firewall Blocking (IP & Executable) | **VERIFIED OPERATIONAL** | Strict IP/path validation + `netsh advfirewall` + SQLite rule tracking | Requires Administrator; **domain-name blocking not supported by Windows IP rules** (UI updated to `"IP Rule Only"`) | `Phase1SecurityRemediationTests` |
| OS DNS Resolver Cache & Shannon Entropy DGA | **HEURISTIC / PARTIAL** | `dnsapi.dll!DnsGetCacheDataTable` + Shannon entropy scoring | **Browser DNS-over-HTTPS (DoH) / DoT bypasses OS DNS cache.** High-entropy CDN domains may score elevated | `Phase1SecurityRemediationTests` |
| External GeoIP Map Geolocation | **OPT-IN (DISABLED BY DEFAULT)** | `GeoIpService` (`ip-api.com` batch query with 30-min bounded TTL cache); disabled unless enabled in Settings | No fake fallback nodes in live mode; explicit `Demo` toggle required for synthetic visualization | `Phase2ForensicPrivacyTests`, `Phase3ReliabilityTests`, `BackendIntegrationTests` |

---

## 4. Anti-Spyware, Peripherals, Stealers & Ransomware Canaries

| Capability | Classification | Underlying Mechanism | Known Limitations / Boundaries | Automated Test Coverage |
|---|---|---|---|---|
| System-Wide Keylogger Hook Detection (`WH_KEYBOARD_LL` / `RIDEV_INPUTSINK`) | **NOT IMPLEMENTED (OS / USER-MODE LIMITATION)** | Honest empty return + explicit API/UI limitation disclosure | Windows does not expose external processes' hooks or raw input sinks to user-mode APIs; requires a kernel driver | `Phase3ReliabilityTests` |
| Live DXGI / BitBlt Screen-Capture Interception | **NOT IMPLEMENTED (OS / USER-MODE LIMITATION)** | Explicit API/UI limitation disclosure | Cannot intercept cross-process DXGI/GDI screen capture calls in user-mode | `Phase3ReliabilityTests` |
| Remote-Admin Tool & Volatile Temp Execution Check | **HEURISTIC / PARTIAL** | `Win32HookApi.ScanScreenCaptureProcesses` (`KNOWN_REMOTE_ADMIN_TOOL`, `SUSPICIOUS_TEMP_EXECUTION`) | Name/path heuristic only; legitimate installers running from Temp can trigger warnings | `Phase3ReliabilityTests` |
| Webcam & Microphone Active Stream Monitor | **VERIFIED OPERATIONAL** | Windows `CapabilityAccessManager\ConsentStore` registry polling (`2500ms`) | Relies on OS ConsentStore updates (standard Windows privacy telemetry) | `PeripheralSecurityTests` |
| BadUSB USB HID Enumeration | **HEURISTIC / PARTIAL** | Win32 Raw Input device enumeration + VID/PID classification (dual-use dev boards labeled informational, never auto-locks workstation) | **Live keystroke timing hook is NOT implemented** (no covert global hook); VID/PID alone can be spoofed | `PeripheralSecurityTests` (21/21), `Phase3ReliabilityTests` |
| Clipboard Secret Detection & 30s Auto-Wipe | **OPT-IN (DISABLED BY DEFAULT)** | Opt-in regex & BIP-39 indicator classifier with zero-leak `[REDACTED: ...]` alerts + 30s wipe | Disabled until enabled in Settings; manual wipe always available | `PeripheralSecurityTests`, `Phase3ReliabilityTests`, `BackendIntegrationTests` |
| Ransomware Honeypot Canaries & Browser Credential Watchers | **HEURISTIC / PARTIAL** | `FileSystemWatcher` + SHA-256 baseline reconciliation + multi-PID `rstrtmgr.dll!RmGetList` (skips indexers/AV, fails closed `UNKNOWN` on ambiguous locks) | **User-mode limitation:** Silent read-only (`OpenRead`) copies that neither modify nor hold file locks cannot be intercepted without a kernel minifilter | `RansomwareCanaryTests` (18/18), `BackendIntegrationTests` |

---

## 5. Forensic Vault, Privacy & Operational Events

| Capability | Classification | Underlying Mechanism | Known Limitations / Boundaries | Automated Test Coverage |
|---|---|---|---|---|
| Opt-In Screen / Webcam / Local Audio Forensics | **OPT-IN (DISABLED BY DEFAULT)** | Explicit consent flags (`false` by default) + visible `CAPTURE_STATUS` UI header indicator + revocable local WASAPI audio | Ambient audio never leaves host; screen/webcam/audio require hardware presence for live capture | `Phase2ForensicPrivacyTests`, `BackendIntegrationTests` |
| Encryption at Rest (Metadata & Vault Media) | **VERIFIED OPERATIONAL** | AES-256-GCM (`EvidenceEncryptionService`) with DPAPI `CurrentUser`-protected key | Same-user malware can call DPAPI under the same Windows user context | `Phase2ForensicPrivacyTests`, `BackendIntegrationTests` |
| Tamper-Evident Hash Chain, External Anchor & Tombstones | **VERIFIED OPERATIONAL** | Serialized monotonic `SequenceNumber`, `PreviousIncidentHash`, HMAC-SHA256, `chain_anchor.manifest`, SHA-256 media bindings, append-only `TOMBSTONE` records | Local anchor detects passive tampering & DB rollback, not an active Administrator/SYSTEM adversary rewriting both key & files | `EvidenceVaultTests` (13/13), `Phase2ForensicPrivacyTests` (9/9), `BackendIntegrationTests` |
| Operational Security Events API (`/api/events` & `/api/events/prune`) | **VERIFIED OPERATIONAL** | Paginated/filtered queries (`severity`, `eventType`, `sourceModule`, `incidentId`, date range) + isolated retention pruning | Strictly separated from Vault `Incidents` and `TOMBSTONE` records | `BackendIntegrationTests` |
| Local API & WebSocket Authentication | **VERIFIED OPERATIONAL** | `127.0.0.1:5050` loopback binding, `X-SysGuard-Token` on all `/api/*` endpoints, Fetch Metadata + loopback peer SID bootstrap, single-use WS tickets with auto-renewal | Same-user local processes with access to user profile could read `session.token` if running as same Windows user | `ApiSecurityTests` (9/9), `BackendIntegrationTests` |
