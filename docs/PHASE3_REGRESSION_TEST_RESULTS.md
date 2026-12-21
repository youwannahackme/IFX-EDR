# SysGuard EDR — Phase 3 Regression & Verification Test Results

**Execution Date:** 2026-12-08  
**Environment:** Windows x64, `.NET 10.0.15`, `Node.js / Vite 8.3.6 / TypeScript`  
**Test Safety Guarantee:** All automated tests executed strictly against isolated temporary SQLite databases, synthetic payloads, and in-memory HTTP stubs. Zero live host processes were terminated, zero real firewall rules or persistence entries were modified, zero personal data was used, and zero webcam/microphone hardware was accessed.

---

## 1. Executive Test Summary (Strictly Separated Categories)

| Test Category | Command Executed | Passed | Failed | Skipped | Status | Artifact / Evidence |
|---|---|---:|---:|---:|---|---|
| **Automated Unit Tests** | `dotnet test tests\SysGuard.Tests\SysGuard.Tests.csproj -c Release --filter "Category=Unit" --logger "trx;LogFileName=Phase3_UnitTests.trx"` | **196** | **0** | **0** | **PASS** | `tests/SysGuard.Tests/TestResults/Phase3_UnitTests.trx` |
| **Automated Backend Integration Tests** | `dotnet test tests\SysGuard.Tests\SysGuard.Tests.csproj -c Release --no-build --filter "Category=Integration" --logger "trx;LogFileName=Phase3_IntegrationTests.trx"` | **6** | **0** | **0** | **PASS** | `tests/SysGuard.Tests/TestResults/Phase3_IntegrationTests.trx` |
| **Backend Release Compilation** | `dotnet build backend\SysGuard.Backend.csproj -c Release` | — | 0 errors | — | **PASS** | `backend/bin/Release/net10.0-windows/SysGuard.Backend.dll` (1 pre-existing CS0618 `WasapiCapture` warning) |
| **Frontend Type-Check & Prod Build** | `npm run build` (`tsc -b && vite build`) | — | 0 errors | — | **PASS** | `frontend/dist/` (`2,510` modules transformed, `9.46s`) |
| **Release Self-Hosted Publish** | `dotnet publish backend\SysGuard.Backend.csproj -c Release -o backend\publish` + copy `frontend/dist/*` to `backend/publish/wwwroot/` | — | 0 errors | — | **PASS** | `backend/publish/SysGuard.Backend.exe` + `backend/publish/wwwroot/index.html` |
| **Microbenchmarks (`Category=Benchmark`)** | *(Not counted as detection accuracy)* | N/A | N/A | N/A | **SEPARATED** | Benchmarks are excluded from security pass counts |
| **Live Hardware & Destructive Host Tests** | *(Blocked by safety policy in automated harness)* | N/A | N/A | N/A | **MANUAL ONLY** | See Section 5 below |

---

## 2. Unit Test Suite Breakdown (`Phase3_UnitTests.trx` — 196 / 196 Passed)

| Test Class | Passed | Failed | Primary Scope Verified |
|---|---:|---:|---|
| `SysGuard.Tests.ApiSecurityTests` | 9 | 0 | API token auth, Fetch Metadata bootstrap, single-use WS ticket validation |
| `SysGuard.Tests.EvidenceVaultTests` | 13 | 0 | HMAC-SHA256 hash chain, anchor tampering, sequence gaps, rollback checks |
| `SysGuard.Tests.LolBinInspectorTests` | 12 | 0 | UTF-16LE `-enc` PowerShell decoding, `certutil`, `mshta`, `rundll32`, `bitsadmin` |
| `SysGuard.Tests.PeripheralSecurityTests` | 21 | 0 | BadUSB VID/PID classification, timing heuristics, dual-use dev boards, clipboard secrets |
| `SysGuard.Tests.Phase1SecurityRemediationTests` | 78 | 0 | Auth enforcement, persistence allowlists, firewall IP/path validation, process safety |
| `SysGuard.Tests.Phase2ForensicPrivacyTests` | 9 | 0 | Concurrent incident sequencing, AES-256-GCM encryption, auditable tombstones, media bindings, opt-in privacy defaults |
| `SysGuard.Tests.Phase3ReliabilityTests` | 11 | 0 | **New Phase 3 unit suite** (detailed below) |
| `SysGuard.Tests.ProcessSafetyTests` | 16 | 0 | PID reuse revalidation, OS process protection, mode-aware enforcement |
| `SysGuard.Tests.RansomwareCanaryTests` | 18 | 0 | SHA-256 canary reconciliation, tamper detection, safe handling |
| `SysGuard.Tests.SignatureVerificationTests` | 9 | 0 | Embedded Authenticode, Windows catalog (`WTD_CHOICE_CATALOG`), unsigned, tampered, missing catalog, expired cert |
| **TOTAL (`Category=Unit`)** | **196** | **0** | **100% Pass — Duration: 6s** |

### New Phase 3 Unit Tests (`Phase3ReliabilityTests.cs` — 11 / 11 Passed)
1. `SignatureAndHashCache_InvalidatesImmediatelyWhenBinaryIsReplacedOnDisk` — Copies signed `C:\Windows\System32\version.dll` to a temp path, verifies `Verified_Microsoft`, overwrites in-place with untrusted bytes, and confirms immediate cache invalidation for both `Win32SignatureApi.VerifyFile` and `Win32ProcessApi.GetFileSha256`.
2. `MicrosoftPublisherCheck_RejectsSpoofedSubstringAndAcceptsAuthenticRdn` — Proves `"CN=Microsoft Partner Evil Tools, O=Evil Corp LLC"` and spoofed-issuer certs are rejected while authentic `O=Microsoft Corporation` + Microsoft CA certs pass.
3. `MapWinVerifyTrustOutcome_MapsRevokedCertificateExplicitly` — Proves `CERT_E_REVOKED (0x800B010C)` maps explicitly to `"Revoked"`.
4. `MemoryScanner_IsKnownJitProcessName_RejectsSubstringSpoofing` — Proves exact base-name matching accepts `chrome`/`dotnet` and rejects `chrome_injector`/`evil_dotnet_loader`.
5. `MemoryScanner_HasValidPeHeader_RequiresBothMzAndPeSignature` — Proves raw `'MZ'` without valid `e_lfanew` -> `'PE\0\0'` returns `false`, while valid PE header returns `true`.
6. `BadUsbTimingUtility_ResetsOnNonMonotonicTimestampAndDeclaresLiveStatus` — Proves `LiveKeystrokeMonitoringStatus == "NOT_IMPLEMENTED_VID_PID_ENUMERATION_ONLY"` and out-of-order timestamps safely reset the burst window.
7. `ClipboardAnalyzer_DetectsModernTokensWithZeroLeakAndAvoidsEnglishProseFalsePositives` — Proves `sk-proj-`, `glpat-`, PGP blocks, and synthetic 12-word BIP-39 lists match with strictly `[REDACTED: ...]` snippets (zero raw secret leakage), while normal 12-word English prose returns `false`.
8. `SpywareHookApi_ReportsHonestUserModeLimitationsWithoutSelfProcessFalsePositives` — Proves `ScanRawInputKeyloggers` returns empty and limitation constants explicitly declare user-mode/DXGI boundaries.
9. `NetworkApi_FlagsSuspiciousIpv4AndIpv6Sockets_AndRejectsIpv6SetTcpEntry` — Proves suspicious IPv6 `pwsh` and IPv4 `certutil` sockets are flagged, and `CloseTcpConnection` explicitly rejects IPv6 endpoints cleanly.
10. `GeoIpService_UsesCacheWhenExternalOptInEnabled_AndBlocksWhenDisabled` — Proves zero outbound HTTP calls when disabled by default, and single HTTP call + cache hit when opted in.
11. `PersistenceApi_InvalidatesCacheCleanlyAndPopulatesScanMetadata` — Proves cache invalidation and scan metadata availability.

---

## 3. Backend Integration Test Suite Breakdown (`Phase3_IntegrationTests.trx` — 6 / 6 Passed)

| Test Method (`SysGuard.Tests.BackendIntegrationTests`) | Outcome | What Was Verified End-to-End |
|---|---|---|
| `AuthMiddleware_EnforcesTokenAcrossAllSensitiveRoutes_AndSingleUseWsTickets` | **PASS** | Unauthenticated & wrong-token requests return `401` across `/api/events`, `/api/events/prune`, `/api/vault`, `/api/vault/verify-chain`, `/api/settings`, `/api/personaldefense/*`, `/api/processes`, `/api/persistence`, `/api/network`; valid session token succeeds; single-use WS ticket succeeds once and rejects replay. |
| `EventsController_PaginatesFiltersAndCorrelatesByIncidentId` | **PASS** | Real `EventsController` + isolated SQLite DB verifies `incidentId` correlation filtering, `severity` filtering, `totalCount`, `totalPages`, and descending timestamp pagination. |
| `EventsController_PruneExpiredSecurityEvents_NeverModifiesForensicVaultIncidents` | **PASS** | Seeds expired operational `SecurityEvents` and an expired Vault `IncidentRecord` in the same SQLite DB; `POST /api/events/prune` removes expired `SecurityEvents` while leaving Vault `Incidents` and HMAC chain (`VERIFIED_CHAIN_INTEGRITY`) 100% untouched. |
| `SettingsController_DefaultsAllSensitiveSensorsOff_AndWiresOptInChanges` | **PASS** | Verifies all 6 privacy-sensitive settings (`Screen`, `Webcam`, `Audio`, `Discord`, `GeoIP`, `Clipboard`) default to `false`, and saving opt-in changes immediately updates runtime `PeripheralSecurityService.ClipboardMonitoringEnabled` and `GeoIpService.ExternalLookupEnabled`. |
| `PersonalDefenseController_SimulateCanaryAndStatus_ReturnsTruthfulMetadataAndPersistsEvent` | **PASS** | Verifies `GET /api/personaldefense/status` reports honest BadUSB/Stealer limitations and active `operationalMode`, and `POST /api/personaldefense/simulate-canary` persists `RANSOMWARE_CANARY_SIMULATION` in `SecurityEvents`. |
| `ForensicVault_EncryptedRecord_VerifyAndAuditableTombstonePreservesChain` | **PASS** | Verifies `SignAndAnchorIncidentAsync` encrypts sensitive fields at rest (`[ENCRYPTED_IN_VAULT]`), `TombstoneIncidentAsync` appends a signed `TOMBSTONE` without rewriting history, and `VerifyIncidentChainCoreAsync` confirms `VERIFIED_CHAIN_INTEGRITY` across all 3 chained records. |

---

## 4. Frontend & Release Publish Verification

- **TypeScript Strict Check + Vite Production Bundle (`frontend/`):**
  - `dist/index.html`: `0.45 kB`
  - `dist/assets/index-wA2S707A.css`: `45.54 kB`
  - `dist/assets/index-Czq56ouD.js`: `1,028.11 kB` (`291.24 kB` gzipped)
  - Zero TypeScript errors, zero Vite build errors.
- **Self-Hosted Release Artifacts (`backend/publish/`):**
  - Published `SysGuard.Backend.exe` (`Release`, `x64`) and copied updated `frontend/dist/*` into `backend/publish/wwwroot/`.
  - Confirmed `Test-Path .git == False` (no Git repository initialized).

---

## 5. Manual & Live Hardware Verification Checklist (Not Executed Automatically)

The following scenarios require physical hardware, elevated host interaction, or live browser visual inspection and were **not** executed by the automated non-destructive test harness:
1. **Live Physical USB HID Device Attachment:** Plugging in a physical USB keyboard or Teensy/Digispark board to observe live `BADUSB_ALERT` WS delivery in `PeripheralsView`.
2. **Live Opt-In Webcam / Microphone / Screen Capture:** Enabling sensors in Settings on a workstation with physical camera/mic hardware to observe the red header `CAPTURE_STATUS` indicator, encrypted vault preview decryption, and mid-recording audio consent revocation.
3. **Live Elevated Windows Firewall Rule Creation/Removal:** Launching `Run-SysGuard.ps1` as Administrator and testing 1-click IPv4/IPv6/Executable block & unblock rules against live Windows Defender Firewall.
4. **Live Browser Visual Smoke Test (`http://127.0.0.1:5050`):** Confirming Light/Dark themes, Testing Lab (`TC-01` through `TC-12` including `TC-08` canary simulation), Vault **Verify Chain / Verify / Export JSON**, and Global Map **Demo** toggle render cleanly in Chrome/Edge.
