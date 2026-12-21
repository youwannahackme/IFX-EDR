# SysGuard EDR — Phase 2: Forensic Chain Integrity & Privacy Remediation Report

**Date:** `2026-12-08`  
**External Pre-Edit Backup:** `C:\Users\whoami_404\.gemini\antigravity\brain\d38c5651-8a9f-44b6-bbb3-2bd22d04b247\scratch\phase2_backup\` (`17` files backed up prior to editing; no `.git` repository initialized).  
**GUI Preservation:** Existing dashboard layout, theme, navigation, typography, and workflows were preserved unchanged.

---

## 1. Forensic Chain & Evidence Integrity Remediations

1. **Serialized Concurrent Sequencing & `PreviousIncidentHash` Consistency (`VaultController.cs`, `ProcessMonitorService.cs`):**
   - Added a static `SemaphoreSlim ChainWriteLock` + explicit EF Core SQLite transactions around `SignAndAnchorIncidentAsync`, `TombstoneIncidentAsync`, `TombstoneAllIncidentsAsync`, `ApplyRetentionPolicyAsync`, and `AppendArtifactBindingAsync`.
   - Replaced `ProcessMonitorService.cs`'s unlocked `OrderByDescending(i => i.Timestamp)` / `Max(SequenceNumber)+1` logic with `VaultController.SignAndAnchorIncidentAsync(..., encryptMetadata: true)`.
   - Fixed a latent SQLite `DateTimeKind.Unspecified` vs `DateTimeKind.Utc` bug discovered during `.AsNoTracking()` testing by canonicalizing all HMAC and anchor timestamps via `FormatCanonicalUtc(DateTime)` (`yyyy-MM-ddTHH:mm:ss.fffffffZ`).
   - Added explicit `inc.PreviousIncidentHash == previousHash` verification in `VerifyIncidentChainCoreAsync`.
2. **Auditable Tombstone Deletion & Retention (No Silent History Rewriting):**
   - Added `RecordType` (`"INCIDENT"` | `"TOMBSTONE"` | `"ARTIFACT_BINDING"`), `TombstoneTargetId`, `DeletionReason`, `IsPurged`, `EncryptedMetadataPayload`, and `CapturePurpose` to [IncidentRecord.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Data/Entities/IncidentRecord.cs) (with non-destructive `ALTER TABLE` schema sync in [Program.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Program.cs)).
   - `DELETE /api/vault/{id}`, `DELETE /api/vault/clear-all`, and `POST /api/vault/apply-retention` (plus startup retention sweep) securely delete on-disk media artifacts, mark the original row `IsPurged = true` **without altering any signed fields**, and append a new monotonic signed `TOMBSTONE` record advancing `chain_anchor.manifest` atomically (`temp` + `File.Move`).
   - `GET /api/vault` returns active unpurged incidents by default (`?includeTombstones=true` exposes the full audit trail), while `GET /api/vault/verify-chain` validates the unbroken historical chain including tombstones.
3. **Cryptographic Media File Integrity Binding:**
   - Bound `EvidenceManifestJson` (containing plaintext SHA-256 hashes of captured snapshot/webcam artifacts) and tombstone/binding metadata into `ComputeIncidentSignature`.
   - Bound asynchronous ambient audio hashes via signed `ARTIFACT_BINDING` chain records (`AudioRecordingService.cs` -> `VaultController.AppendArtifactBindingAsync`) without rewriting original incident records.
   - Upgraded `VerifyIncidentChainCoreAsync` to re-hash live on-disk media files (decrypting `SGENC1` envelopes first) and fail with `MEDIA_EVIDENCE_TAMPERED` if any image or audio file is replaced, altered, or swapped across incidents.
4. **Database Rollback Protection:**
   - `SignAndAnchorIncidentAsync` verifies the existing signed `chain_anchor.manifest` against the database head before appending; if the database was rolled back below the anchor sequence (or the anchor is tampered), it fails closed with `DATABASE_ROLLBACK_DETECTED` / `ANCHOR_FILE_TAMPERED` rather than silently overwriting the anchor.

---

## 2. Encryption at Rest & Privacy-by-Default Remediations

1. **AES-256-GCM Encryption at Rest ([EvidenceEncryptionService.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Services/Forensics/EvidenceEncryptionService.cs)):**
   - Encrypts screenshots, webcam frames, ambient audio recordings, and sensitive incident metadata (`CommandLine`, `ExecutablePath`, `ParentProcessName`) using `AES-256-GCM` (`SGENC1` header + 12-byte random nonce + 16-byte tag) with Associated Data (`"{incidentId}|{artifactType}"`) preventing cross-incident artifact swapping.
   - Uses a separate 256-bit DEK (`vault_media.key`) protected with Windows DPAPI (`CurrentUser`) and strict NTFS file DACLs, failing closed on key corruption.
   - [ScreenCaptureService.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Services/Forensics/ScreenCaptureService.cs), [WebcamCaptureService.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Services/Forensics/WebcamCaptureService.cs), and [AudioRecordingService.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Services/Forensics/AudioRecordingService.cs) encode strictly in memory and write only ciphertext to disk (zero plaintext media files created).
   - `VaultController` decrypts media in memory for authenticated requests (`X-SysGuard-Token` + `Cache-Control: no-store`) while preserving HTTP 206 range streaming for `AudioPlayer` and backward compatibility for legacy unencrypted files.
2. **Explicit Opt-In Consent, Documented Purpose & Visible Capture Indicator:**
   - **All sensitive captures default to `false`:** `EnableScreenCapture = false` (changed from `true`), `EnableWebcamCapture = false`, `EnableAudioCapture = false`.
   - Every sensor has an explicit documented purpose surfaced in `GET /api/settings` and [SettingsModal.tsx](file:///c:/Users/whoami_404/Desktop/monitor/frontend/src/components/vault/SettingsModal.tsx).
   - **Visible Capture Indicator:** `ProcessMonitorService`, `SettingsController.TriggerTestAlert`, and `AudioRecordingService` broadcast `CAPTURE_STATUS` WebSocket events (`active: true/false`, `sensor`, `purpose`), displayed as a compact pulsing pill in [Header.tsx](file:///c:/Users/whoami_404/Desktop/monitor/frontend/src/components/common/Header.tsx) strictly while a capture is running.
   - **Live Consent Withdrawal:** Disabling `EnableAudioCapture` immediately calls `AudioRecordingService.RevokeActiveRecordings()`, canceling any in-flight microphone recording and discarding its memory buffer.
3. **Offline-By-Default External Integrations:**
   - [GeoIpService.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Services/Network/GeoIpService.cs): External `ip-api.com` lookups are **disabled by default** (`EnableExternalGeoIp = false`); hardcoded developer IP/city (`103.166.151.33` / Faisalabad / McSOL) removed and replaced with neutral local-only defaults (`127.0.0.1` / `LOC`); CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), link-local, and multicast ranges are now classified private; offline fallbacks no longer permanently pollute `_cache`.
   - [DiscordAlertDispatcher.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Services/Forensics/DiscordAlertDispatcher.cs): External Discord dispatch is **disabled by default** (`EnableDiscordAlerts = false`), enforces strict HTTPS Discord webhook validation, decrypts consented images strictly in memory, and never transmits audio.

---

## 3. All Changed & Added Files

### Backend (`12` Files: `1` New + `11` Modified)
- **New:** [EvidenceEncryptionService.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Services/Forensics/EvidenceEncryptionService.cs)
- **Modified:** [IncidentRecord.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Data/Entities/IncidentRecord.cs), [SysGuardDbContext.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Data/SysGuardDbContext.cs), [VaultController.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Controllers/VaultController.cs), [SettingsController.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Controllers/SettingsController.cs), [ProcessMonitorService.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Services/Background/ProcessMonitorService.cs), [ScreenCaptureService.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Services/Forensics/ScreenCaptureService.cs), [WebcamCaptureService.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Services/Forensics/WebcamCaptureService.cs), [AudioRecordingService.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Services/Forensics/AudioRecordingService.cs), [DiscordAlertDispatcher.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Services/Forensics/DiscordAlertDispatcher.cs), [GeoIpService.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Services/Network/GeoIpService.cs), [Program.cs](file:///c:/Users/whoami_404/Desktop/monitor/backend/Program.cs)

### Frontend (`5` Modified)
- [types/index.ts](file:///c:/Users/whoami_404/Desktop/monitor/frontend/src/types/index.ts), [api.ts](file:///c:/Users/whoami_404/Desktop/monitor/frontend/src/services/api.ts), [App.tsx](file:///c:/Users/whoami_404/Desktop/monitor/frontend/src/App.tsx), [Header.tsx](file:///c:/Users/whoami_404/Desktop/monitor/frontend/src/components/common/Header.tsx), [SettingsModal.tsx](file:///c:/Users/whoami_404/Desktop/monitor/frontend/src/components/vault/SettingsModal.tsx)

### Tests (`1` New)
- [Phase2ForensicPrivacyTests.cs](file:///c:/Users/whoami_404/Desktop/monitor/tests/SysGuard.Tests/Phase2ForensicPrivacyTests.cs) (`9` isolated synthetic test methods; zero personal data used)

---

## 4. Actual Test Execution & Build Results

- **Backend Build:** `dotnet build backend\SysGuard.Backend.csproj -c Release` — **Succeeded (`0` Errors, `1` pre-existing `CS0618` `WasapiCapture` obsolete warning).**
- **Frontend Build:** `npm run build` (`tsc -b && vite build`) — **Succeeded (`0` Errors, `2510` modules transformed).**
- **Self-Hosted Publish & Sync:** `dotnet publish ... -o backend\publish` + `frontend\dist` -> `backend\publish\wwwroot` — **Succeeded (`exit code 0`).**
- **Unit Test Suite:** `dotnet test tests\SysGuard.Tests\SysGuard.Tests.csproj -c Release --no-build --filter "Category=Unit" --logger "trx;LogFileName=Phase2_UnitTests.trx"`
  - **Result:** **`185 / 185` Passed (`0` Failed, `0` Skipped)** in `7s` (TRX: [Phase2_UnitTests.trx](file:///c:/Users/whoami_404/Desktop/monitor/tests/SysGuard.Tests/TestResults/Phase2_UnitTests.trx)).
  - Includes all `9/9` new `Phase2ForensicPrivacyTests` (concurrent incidents, AES-256-GCM encryption/decryption & AAD swap rejection, encrypted metadata at rest, media replacement & audio swap detection, authorized tombstone deletion, 30-day retention tombstoning, DB rollback refusal, opt-in zero-capture verification, and GeoIP/Discord offline-by-default + consent withdrawal), all `13/13` `EvidenceVaultTests`, and all `78/78` `Phase1SecurityRemediationTests`.
  - *(Note: On the first run, `Case6b_ExpiredSigningCertificate_RejectedAndMappedExplicitlyAsExpired` hit a pre-existing PowerShell cert-signing timing race while `184/185` passed; clean re-run passed `185/185`.)*

---

## 5. Remaining Risks & Honest Security Boundaries

1. **Same-User Malware Isolation (Unresolved Architectural Boundary):** Phase 1 and Phase 2 do **not** isolate SysGuard from malware running inside the **same Windows user account** (`TokenUser` SID matches SysGuard; same-user processes can read `session.token` and invoke `ProtectedData.Unprotect` under `DataProtectionScope.CurrentUser`).
2. **No Full Immutability Against a Compromised Administrator or Same-User Attacker:** Because `vault_hmac.key`, `vault_media.key`, SQLite, and `chain_anchor.manifest` all reside on the same Windows host under `CurrentUser` DPAPI, a Local Administrator or same-user attacker can extract both keys and forge SQLite rows, encrypted media, and `chain_anchor.manifest`. Achieving true post-compromise immutability requires off-host WORM/append-only remote anchoring or hardware-backed asymmetric signing (TPM/HSM).
3. **Plaintext HTTP When External GeoIP Is Explicitly Opted In:** Free `ip-api.com` uses `http://` when `EnableExternalGeoIp` is turned on by the operator; switching to an HTTPS GeoIP provider or local offline MaxMind GeoLite2 database is recommended for future hardening.
4. **Other Pre-Existing P1/P2 Items Outside Phase 2 Scope:** Stale path-only `_sigCache`/`_hashCache`, `Win32SignatureApi` revocation flag & `"Microsoft"` substring check, dead `Win32HookApi` keylogger/screen stubs, unwired live BadUSB timing hook, IPv6 socket visibility, `SecurityEvents` read endpoint/retention, and `TestingLabModal TC-08` button wiring remain for subsequent phases.

---

## 6. Blocked / Manual Verification Items

1. **Live Physical Hardware Capture (Webcam/Microphone/GDI Desktop):** Intentionally not executed in automated tests per safety rules; requires manual interactive opt-in testing on a host with physical camera/microphone hardware to verify visual/audio playback end-to-end in the browser.
2. **Live Existing `C:\ProgramData\SysGuard\sysguard.db` Schema Migration & Retention Sweep:** The existing host database was not mutated during automated tests; startup `ALTER TABLE` additions, ACL hardening, and retention tombstoning will run automatically upon the next live launch of `SysGuard.Backend.exe`.
3. **Pre-Existing Flaky Timing Window in `Case6b_ExpiredSigningCertificate`:** Uses a very short-lived certificate with PowerShell `Set-AuthenticodeSignature` and can intermittently expire during slow host CPU spikes.
