export interface ProcessDto {
  pid: number;
  parentPid: number;
  name: string;
  executablePath: string;
  elevationType: string;
  isElevated: boolean;
  sha256: string;
  workingSetMb: number;
  threadCount: number;
}

export interface SocketConnection {
  protocol: string;
  addressFamily?: 'IPv4' | 'IPv6' | string;
  localEndpoint: string;
  remoteEndpoint: string;
  state: string;
  pid: number;
  processName: string;
  executablePath?: string;
  isSuspicious: boolean;
  anomalyReason?: string;
  remoteIp?: string;
  city?: string;
  country?: string;
  countryCode?: string;
  latitude?: number;
  longitude?: number;
  isp?: string;
  isLocal?: boolean;
}

export interface HostLocationInfo {
  ip: string;
  country: string;
  countryCode: string;
  city: string;
  latitude: number;
  longitude: number;
  isp: string;
  timezone: string;
}

export interface FirewallRule {
  id: string;
  targetType: 'IP' | 'Executable';
  targetValue: string;
  direction: string;
  action: string;
  ruleName: string;
  createdAt: string;
  isActive: boolean;
}

export interface SpywareSuspicion {
  pid: number;
  processName: string;
  executablePath: string;
  threatType: 'KEYLOGGER_SUSPECT' | 'SCREEN_CAPTURE_ACTIVE' | 'PROCESS_HOLLOWING' | 'UNBACKED_RWX_MEMORY' | 'REFLECTIVE_PE_INJECTED' | string;
  details: string;
  severity: 'Warning' | 'Critical';
  detectedAt: string;
}

export interface MemoryThreatRecord {
  pid: number;
  processName: string;
  executablePath: string;
  threatType: string;
  baseAddress: string;
  regionSizeBytes: number;
  protection: string;
  details: string;
  severity: 'Warning' | 'Critical';
  detectedAt: string;
}

export interface DnsQueryItem {
  domain: string;
  recordType: string;
  rawType: number;
  threatAssessment: 'Safe' | 'Suspicious_TLD' | 'Dynamic_DNS' | 'High_Entropy_DGA' | string;
  threatCategory: string;
  entropyScore: number;
  isBlocked: boolean;
  timestamp: string;
}

export interface IncidentRecord {
  id: string;
  processName: string;
  pid: number;
  parentPid: number;
  parentProcessName?: string;
  executablePath: string;
  commandLine?: string;
  sha256Hash: string;
  elevationType: string;
  timestamp: string;
  vaultDirectory: string;
  screenSnapshotPath: string;
  webcamImagePath: string;
  audioFilePath: string;
  audioStatus: 'Recording' | 'Ready' | 'Failed' | 'Disabled';
  audioDurationSeconds: number;
  discordDeliveryStatus: 'Delivered' | 'Failed' | 'Pending' | 'Skipped';
  discordErrorMessage?: string;
}

export interface InteractiveThreatPayload {
  pid: number;
  processName: string;
  executablePath?: string;
  threatType: string;
  details: string;
  severity: string;
  detectedAt?: string;
}

export interface ThreatNeutralizedPayload {
  pid: number;
  processName: string;
  parentName?: string;
  parentPid?: number;
  action: string;
  reason: string;
  canaryPath?: string;
  timestamp: string;
}

export interface TelemetryEnvelope<T = any> {
  type: 'SYSTEM_STATUS' | 'PROCESS_START' | 'PROCESS_EXIT' | 'ADMIN_ALERT' | 'AUDIO_READY' | 'CAPTURE_STATUS' | 'NETWORK_UPDATE' | 'SPYWARE_ALERT' | 'PERSISTENCE_ALERT' | 'INTERACTIVE_WARNING_POPUP' | 'THREAT_NEUTRALIZED' | 'RANSOMWARE_BLOCKED' | 'THREAT_DECISION_EXECUTED' | 'PERIPHERAL_ALERT' | 'STEALER_BLOCKED' | 'BADUSB_ALERT' | 'CLIPBOARD_ALERT';
  timestamp: string;
  payload: T;
}

export interface CaptureStatusPayload {
  active: boolean;
  sensor: string;
  incidentId?: string;
  purpose?: string;
  durationSeconds?: number;
}

export interface SettingsDto {
  discordWebhookUrl: string;
  audioDurationSeconds: number;
  operationalMode?: 'DETECT_AND_ALERT' | 'MONITOR_ONLY' | 'ACTIVE_DEFENSE';
  enableAudioCapture?: boolean;
  enableWebcamCapture?: boolean;
  enableScreenCapture?: boolean;
  enableDiscordAlerts?: boolean;
  enableExternalGeoIp?: boolean;
  enableClipboardMonitoring?: boolean;
  evidenceRetentionDays?: number;
  securityEventRetentionDays?: number;
  enableAiAnalyst?: boolean;
  aiProvider?: string;
  aiEndpointUrl?: string;
  aiModel?: string;
  aiTimeoutSeconds?: number;
  aiMaxContextChars?: number;
  aiMaxOutputTokens?: number;
  capturePurposes?: {
    screen: string;
    webcam: string;
    audio: string;
  };
}

export interface ProcessWhitelistItem {
  sha256Hash: string;
  processName: string;
  addedAt: string;
  reason?: string;
}

export interface PersistenceItem {
  id: string;
  category: 'Registry' | 'StartupFolder' | 'ScheduledTask' | 'WmiConsumer' | 'DllExtension';
  name: string;
  location: string;
  command: string;
  targetPath: string;
  fileExists: boolean;
  sha256: string;
  signer: string;
  signatureStatus: 'Verified_Microsoft' | 'Verified_ThirdParty' | 'Unsigned' | 'File_Missing' | 'Tampered' | 'Untrusted_Root';
  isEnabled: boolean;
  targetType?: string;
  referencedDllPath?: string;
  dllExists?: boolean;
  dllSha256?: string;
  dllSigner?: string;
  dllSignatureStatus?: string;
  verificationNotes?: string;
}

export interface DetailedFileVerification {
  path: string;
  fileExists: boolean;
  status: string;
  signer: string;
  sha256: string;
  isPeBinary: boolean;
  isDll: boolean;
  peType: string;
  architecture: string;
  fileSizeBytes: number;
  lastModifiedUtc?: string | null;
  companyName?: string | null;
  fileDescription?: string | null;
  productName?: string | null;
  originalFilename?: string | null;
  fileVersion?: string | null;
  certSubject?: string | null;
  certIssuer?: string | null;
  certThumbprint?: string | null;
  certExpiresUtc?: string | null;
  riskFlags: string[];
  loadedByProcesses: string[];
}

export interface BaseApiResponse<T = any> {
  success: boolean;
  message?: string;
  data?: T;
  [key: string]: any;
}

export interface ShieldStatusDto {
  autoKillRansomware: boolean;
  parentChildDefense: boolean;
  interactiveWarningPopups: boolean;
  antiTamperDacl: boolean;
  honeypotCanariesActive: boolean;
  engine: string;
}

export interface ThreatDecisionPayload {
  pid: number;
  action: 'KILL' | 'RESUME' | 'WHITELIST';
  executablePath?: string;
  threatType?: string;
}

export interface ThreatDecisionResult {
  success: boolean;
  action: 'KILLED' | 'RESUMED' | 'WHITELISTED' | string;
  pid: number;
  killed?: boolean;
  resumed?: boolean;
  hash?: string;
}

export interface TestAlertResponse {
  success: boolean;
  incidentId: string;
  discordDelivery: string;
  discordError?: string | null;
  message: string;
}

export interface SpywareTelemetryResponse {
  timestamp: string;
  keyloggers: SpywareSuspicion[];
  screenCaptures: SpywareSuspicion[];
  memoryInjections?: MemoryThreatRecord[];
  totalSuspects: number;
  capabilities?: {
    keyloggerDetection: string;
    screenCaptureDetection: string;
    memoryScanner: string;
  };
}

export interface DeletePersistenceRequest {
  category: string;
  location: string;
  name: string;
  targetPath: string;
}

export interface ActiveStreamInfo {
  deviceType: 'webcam' | 'microphone' | string;
  appName: string;
  executablePath: string;
  isPackaged: boolean;
  lastUsedStart: string;
  isCurrentlyActive: boolean;
}

export interface PersonalDefenseStatus {
  peripheralSecurity: {
    activeStreams: ActiveStreamInfo[];
    webcamInUse: boolean;
    microphoneInUse: boolean;
    connectedKeyboardsCount: number;
    badUsbShieldActive: boolean;
    badUsbLiveTimingStatus?: string;
    clipboardMonitoringEnabled?: boolean;
    clipboardAutoWipeEnabled: boolean;
    limitations?: {
      badUsb: string;
      clipboard: string;
    };
  };
  stealerAndRansomware: {
    stealerShieldActive: boolean;
    protectedBrowsers: string[];
    canaryProtectionActive: boolean;
    monitoredDirectories: string[];
    totalCanariesActive: number;
    operationalMode?: string;
    stealerLimitation?: string;
  };
}

export interface SecurityEventDto {
  id: string;
  eventType: string;
  severity: string;
  sourceModule: string;
  detailsJson: string;
  incidentId?: string | null;
  timestamp: string;
}

export interface SecurityEventsPageResponse {
  totalCount: number;
  page: number;
  pageSize: number;
  totalPages: number;
  items: SecurityEventDto[];
}

// ==========================================
// Phase 4: Local AI Security Analyst Types
// ==========================================
export interface AiTrustBoundarySummary {
  localInferenceOnly: boolean;
  canExecuteShellCommands: boolean;
  canTerminateProcesses: boolean;
  canModifyFirewall: boolean;
  canDeletePersistence: boolean;
  canChangeOperationalMode: boolean;
  canUploadForensicMedia: boolean;
  allActionsRequireHumanAuthorization: boolean;
}

export interface AiStatusResponse {
  enabled: boolean;
  available: boolean;
  providerName: string;
  endpointUrl: string;
  configuredModel: string;
  configuredModelInstalled: boolean;
  availableModels: string[];
  timeoutSeconds: number;
  maxContextChars: number;
  maxOutputTokens?: number;
  endpointReachable?: boolean;
  inferenceHealthCheckPassed?: boolean;
  statusCode: string;
  message: string;
  trustBoundaries: AiTrustBoundarySummary;
}

export interface AiTargetSummary {
  id: string;
  kind: 'INCIDENT' | 'SECURITY_EVENT' | string;
  title: string;
  subtitle: string;
  severity: string;
  timestampUtc: string;
  correlatedIncidentId?: string | null;
}

export interface AiInvestigationTargetsResponse {
  incidents: AiTargetSummary[];
  recentEvents: AiTargetSummary[];
}

export interface VerifiedEvidenceItem {
  evidenceId: string;
  kind: string;
  timestampUtc: string;
  sourceModule: string;
  severity: string;
  summary: string;
}

export interface VerifiedFactItem {
  statement: string;
  evidenceId: string;
  source: string;
}

export interface DetectionEngineFindingItem {
  ruleOrDetector: string;
  severity: string;
  details: string;
  evidenceId: string;
}

export interface AiHypothesisItem {
  hypothesis: string;
  confidence: string;
  citedEvidenceIds: string[];
  isAiGenerated: boolean;
}

export interface MitreAttackMapping {
  techniqueId: string;
  techniqueName: string;
  tactic: string;
  rationale: string;
  confidence: string;
  citedEvidenceIds: string[];
  isAiHypothesis: boolean;
}

export interface FalsePositiveAssessment {
  likelihood: string;
  rationale: string;
  benignExplanations: string[];
  confirmingChecks: string[];
  citedEvidenceIds: string[];
  isAiGenerated: boolean;
}

export interface GroundedTimelineEntry {
  timestampUtc: string;
  evidenceId: string;
  source: string;
  eventSummary: string;
  aiContextNote?: string | null;
  isVerifiedRecord: boolean;
}

export interface AdvisoryActionStep {
  priority: string;
  category: string;
  action: string;
  rationale: string;
  citedEvidenceIds: string[];
  requiresHumanAuthorization: boolean;
  automatedExecutionPermitted: boolean;
}

export interface AiValidationMetadata {
  responseValidated: boolean;
  promptInjectionDetectedInTelemetry: boolean;
  secretsRedactedCount: number;
  contextTruncated: boolean;
  contextCharsSent: number;
  contextBudgetChars: number;
  strippedHallucinatedRefs: string[];
  blockedUnauthorizedClaims: string[];
  validationWarnings: string[];
}

export interface AiAnalysisResponse {
  success: boolean;
  aiGenerated: boolean;
  statusCode: string;
  message: string;
  targetId?: string | null;
  targetKind?: string | null;
  providerName: string;
  modelUsed: string;
  latencyMs: number;
  verifiedFacts: VerifiedFactItem[];
  detectionEngineFindings: DetectionEngineFindingItem[];
  aiExplanation?: string | null;
  aiHypotheses: AiHypothesisItem[];
  unverifiedPossibilities: string[];
  correlationNarrative?: string | null;
  mitreAnalysis: MitreAttackMapping[];
  falsePositiveAssessment?: FalsePositiveAssessment | null;
  timeline: GroundedTimelineEntry[];
  recommendedSteps: AdvisoryActionStep[];
  verifiedEvidenceIndex: VerifiedEvidenceItem[];
  validation: AiValidationMetadata;
}

export interface AiSecurityReportResponse {
  success: boolean;
  aiGenerated: boolean;
  statusCode: string;
  message: string;
  reportId: string;
  generatedAtUtc: string;
  executiveSummary: string;
  analysis: AiAnalysisResponse;
  markdownReport: string;
}

export interface AiChatResponse {
  success: boolean;
  aiGenerated: boolean;
  refusedBySecurityBoundary: boolean;
  statusCode: string;
  answer: string;
  verifiedFactsReferenced: VerifiedFactItem[];
  aiHypotheses: AiHypothesisItem[];
  unverifiedPossibilities: string[];
  recommendedSteps: AdvisoryActionStep[];
  verifiedCitations: string[];
  availableEvidenceIndex: VerifiedEvidenceItem[];
  validation: AiValidationMetadata;
  providerName: string;
  modelUsed: string;
  latencyMs: number;
}



