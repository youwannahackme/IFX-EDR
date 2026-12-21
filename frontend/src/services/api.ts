import axios, { AxiosInstance } from 'axios';
import {
  ProcessDto,
  SocketConnection,
  FirewallRule,
  SpywareSuspicion,
  MemoryThreatRecord,
  DnsQueryItem,
  IncidentRecord,
  SettingsDto,
  ProcessWhitelistItem,
  PersistenceItem,
  DetailedFileVerification,
  HostLocationInfo,
  BaseApiResponse,
  ShieldStatusDto,
  ThreatDecisionPayload,
  ThreatDecisionResult,
  TestAlertResponse,
  SpywareTelemetryResponse,
  DeletePersistenceRequest,
  PersonalDefenseStatus,
  SecurityEventsPageResponse,
  AiStatusResponse,
  AiInvestigationTargetsResponse,
  AiAnalysisResponse,
  AiSecurityReportResponse,
  AiChatResponse
} from '../types';

// Dedicated Axios instance configured with base URL, timeout, and common headers
export const apiClient: AxiosInstance = axios.create({
  baseURL: '/api',
  timeout: 10000,
  headers: {
    'Content-Type': 'application/json'
  }
});

let sessionToken: string | null = null;
let tokenInitPromise: Promise<string | null> | null = null;

export const getSessionToken = (): string | null => sessionToken;

// Initialize Session Token via Windows-user-bound local session bootstrap
export const initSessionToken = async (forceRefresh = false): Promise<string | null> => {
  if (sessionToken && !forceRefresh) {
    return sessionToken;
  }
  if (tokenInitPromise && !forceRefresh) {
    return tokenInitPromise;
  }

  tokenInitPromise = (async () => {
    try {
      const res = await axios.post(
        '/api/auth/session',
        {},
        {
          timeout: 3000,
          headers: { 'X-SysGuard-Client': 'web-ui' }
        }
      );
      if (res.data?.token) {
        sessionToken = res.data.token;
        apiClient.defaults.headers.common['X-SysGuard-Token'] = sessionToken;
        return sessionToken;
      }
    } catch {
      sessionToken = null;
    } finally {
      tokenInitPromise = null;
    }
    return null;
  })();

  return tokenInitPromise;
};

// Request a short-lived, single-use WebSocket ticket (avoids long-lived tokens in WS URLs)
export const requestWsTicket = async (): Promise<string | null> => {
  try {
    const res = await apiClient.post<{ ticket: string; expiresInSeconds: number }>('/auth/ws-ticket');
    return res.data?.ticket ?? null;
  } catch {
    return null;
  }
};

// Fetch protected Vault image/audio binary via authenticated X-SysGuard-Token header
export const fetchAuthenticatedMediaBlobUrl = async (
  apiRelativePath: string,
  signal?: AbortSignal
): Promise<string> => {
  const normalizedPath = apiRelativePath.startsWith('/api/')
    ? apiRelativePath.slice(4)
    : apiRelativePath;
  const res = await apiClient.get<Blob>(normalizedPath, {
    responseType: 'blob',
    signal
  });
  return URL.createObjectURL(res.data);
};

// Immediate background token retrieval
initSessionToken();

apiClient.interceptors.request.use(async (config) => {
  if (!sessionToken) {
    await initSessionToken();
  }
  if (sessionToken) {
    config.headers['X-SysGuard-Token'] = sessionToken;
  }
  return config;
});

// Response interceptor: refresh token once on 401 (e.g. backend restart) and enrich error messages
apiClient.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error.config;
    if (error.response?.status === 401 && originalRequest && !originalRequest._retriedAuth) {
      originalRequest._retriedAuth = true;
      const freshToken = await initSessionToken(true);
      if (freshToken) {
        originalRequest.headers = originalRequest.headers || {};
        originalRequest.headers['X-SysGuard-Token'] = freshToken;
        return apiClient(originalRequest);
      }
    }

    // Enrich with server-provided error message where available
    const serverMessage = error.response?.data?.message;
    if (serverMessage && !error.message.includes(serverMessage)) {
      error.message = `${error.message}: ${serverMessage}`;
    }
    return Promise.reject(error);
  }
);

export const api = {
  // ==========================================
  // Processes & Execution Control
  // ==========================================
  getProcesses: async (signal?: AbortSignal): Promise<ProcessDto[]> => {
    const res = await apiClient.get<ProcessDto[]>('/processes', { signal });
    return res.data;
  },
  killProcess: async (pid: number): Promise<BaseApiResponse> => {
    const res = await apiClient.post<BaseApiResponse>(`/processes/${pid}/kill`);
    return res.data;
  },
  suspendProcess: async (pid: number): Promise<BaseApiResponse> => {
    const res = await apiClient.post<BaseApiResponse>(`/processes/${pid}/suspend`);
    return res.data;
  },
  resumeProcess: async (pid: number): Promise<BaseApiResponse> => {
    const res = await apiClient.post<BaseApiResponse>(`/processes/${pid}/resume`);
    return res.data;
  },
  whitelistHash: async (sha256Hash: string, processName: string, reason?: string): Promise<BaseApiResponse> => {
    const res = await apiClient.post<BaseApiResponse>('/processes/whitelist', { sha256Hash, processName, reason });
    return res.data;
  },
  getWhitelist: async (signal?: AbortSignal): Promise<ProcessWhitelistItem[]> => {
    const res = await apiClient.get<ProcessWhitelistItem[]>('/processes/whitelist', { signal });
    return res.data;
  },
  removeFromWhitelist: async (hash: string): Promise<BaseApiResponse> => {
    const res = await apiClient.delete<BaseApiResponse>(`/processes/whitelist/${encodeURIComponent(hash)}`);
    return res.data;
  },

  // ==========================================
  // Threat Defense & Autonomous Shield
  // ==========================================
  sendThreatDecision: async (decision: ThreatDecisionPayload): Promise<ThreatDecisionResult> => {
    const res = await apiClient.post<ThreatDecisionResult>('/threatdefense/decision', decision);
    return res.data;
  },
  getShieldStatus: async (signal?: AbortSignal): Promise<ShieldStatusDto> => {
    const res = await apiClient.get<ShieldStatusDto>('/threatdefense/status', { signal });
    return res.data;
  },

  // ==========================================
  // Network & Firewall
  // ==========================================
  getActiveConnections: async (signal?: AbortSignal): Promise<SocketConnection[]> => {
    const res = await apiClient.get<SocketConnection[]>('/network', { signal });
    return res.data;
  },
  getHostLocation: async (signal?: AbortSignal): Promise<HostLocationInfo> => {
    const res = await apiClient.get<HostLocationInfo>('/network/host-location', { signal });
    return res.data;
  },
  blockTarget: async (targetType: 'IP' | 'Executable', targetValue: string): Promise<BaseApiResponse<{ rule?: FirewallRule }>> => {
    const res = await apiClient.post<BaseApiResponse<{ rule?: FirewallRule }>>('/network/block', { targetType, targetValue });
    return res.data;
  },
  getFirewallRules: async (signal?: AbortSignal): Promise<FirewallRule[]> => {
    const res = await apiClient.get<FirewallRule[]>('/network/rules', { signal });
    return res.data;
  },
  deleteFirewallRule: async (id: string): Promise<BaseApiResponse> => {
    const res = await apiClient.delete<BaseApiResponse>(`/network/rules/${encodeURIComponent(id)}`);
    return res.data;
  },
  closeSocket: async (localEndpoint: string, remoteEndpoint: string): Promise<BaseApiResponse> => {
    const res = await apiClient.post<BaseApiResponse>('/network/close-socket', { localEndpoint, remoteEndpoint });
    return res.data;
  },
  getDnsCache: async (signal?: AbortSignal): Promise<DnsQueryItem[]> => {
    const res = await apiClient.get<DnsQueryItem[]>('/network/dns-cache', { signal });
    return res.data;
  },

  // ==========================================
  // Spyware & In-Memory Threats
  // ==========================================
  getSpywareTelemetry: async (signal?: AbortSignal): Promise<SpywareTelemetryResponse> => {
    const res = await apiClient.get<SpywareTelemetryResponse>('/spyware', { signal });
    return res.data;
  },
  getMemoryThreats: async (signal?: AbortSignal): Promise<MemoryThreatRecord[]> => {
    const res = await apiClient.get<MemoryThreatRecord[]>('/spyware/memory', { signal });
    return res.data;
  },

  // ==========================================
  // Forensic Vault
  // ==========================================
  getIncidents: async (signal?: AbortSignal): Promise<IncidentRecord[]> => {
    const res = await apiClient.get<IncidentRecord[]>('/vault', { signal });
    return res.data;
  },
  getIncidentById: async (id: string, signal?: AbortSignal): Promise<IncidentRecord> => {
    const res = await apiClient.get<IncidentRecord>(`/vault/${encodeURIComponent(id)}`, { signal });
    return res.data;
  },
  getIncidentImage: (id: string, type: 'snapshot' | 'webcam'): string => {
    return `/api/vault/${encodeURIComponent(id)}/image/${encodeURIComponent(type)}`;
  },
  getIncidentAudioUrl: (id: string): string => {
    return `/api/vault/${encodeURIComponent(id)}/audio`;
  },
  deleteIncident: async (id: string): Promise<BaseApiResponse<{ id: string }>> => {
    const res = await apiClient.delete<BaseApiResponse<{ id: string }>>(`/vault/${encodeURIComponent(id)}`);
    return res.data;
  },
  clearAllIncidents: async (): Promise<BaseApiResponse<{ count: number }>> => {
    const res = await apiClient.delete<BaseApiResponse<{ count: number }>>('/vault/clear-all');
    return res.data;
  },
  verifyIncident: async (id: string): Promise<any> => {
    const res = await apiClient.get<any>(`/vault/${encodeURIComponent(id)}/verify`);
    return res.data;
  },
  verifyIncidentChain: async (): Promise<any> => {
    const res = await apiClient.get<any>('/vault/verify-chain');
    return res.data;
  },
  exportIncidentJson: async (id: string): Promise<any> => {
    const res = await apiClient.get<any>(`/vault/${encodeURIComponent(id)}/export`);
    return res.data;
  },
  applyRetentionPolicy: async (): Promise<BaseApiResponse<{ purgedCount: number; retentionDays: number }>> => {
    const res = await apiClient.post<BaseApiResponse<{ purgedCount: number; retentionDays: number }>>('/vault/apply-retention');
    return res.data;
  },

  // ==========================================
  // Settings & Alert Simulations
  // ==========================================
  getSettings: async (signal?: AbortSignal): Promise<SettingsDto> => {
    const res = await apiClient.get<SettingsDto>('/settings', { signal });
    return res.data;
  },
  saveSettings: async (settings: Partial<SettingsDto>): Promise<BaseApiResponse> => {
    const res = await apiClient.post<BaseApiResponse>('/settings', settings);
    return res.data;
  },
  triggerTestAlert: async (): Promise<TestAlertResponse> => {
    const res = await apiClient.post<TestAlertResponse>('/settings/test-alert');
    return res.data;
  },
  simulateLolBin: async (type = 'POWERSHELL'): Promise<any> => {
    const res = await apiClient.post<any>(`/processes/lolbin/test?type=${encodeURIComponent(type)}`);
    return res.data;
  },
  simulateBadUsb: async (): Promise<any> => {
    const res = await apiClient.post<any>('/personaldefense/simulate-badusb');
    return res.data;
  },
  simulateHoneypot: async (): Promise<any> => {
    const res = await apiClient.post<any>('/personaldefense/simulate-honeypot');
    return res.data;
  },
  simulateCanary: async (): Promise<any> => {
    const res = await apiClient.post<any>('/personaldefense/simulate-canary');
    return res.data;
  },

  // ==========================================
  // Operational Security Events (Separate from Vault)
  // ==========================================
  getSecurityEvents: async (params?: {
    page?: number;
    pageSize?: number;
    severity?: string;
    eventType?: string;
    sourceModule?: string;
    incidentId?: string;
    fromUtc?: string;
    toUtc?: string;
  }, signal?: AbortSignal): Promise<SecurityEventsPageResponse> => {
    const res = await apiClient.get<SecurityEventsPageResponse>('/events', { params, signal });
    return res.data;
  },
  pruneSecurityEvents: async (retentionDays?: number): Promise<BaseApiResponse<{ prunedCount: number; retentionDays: number }>> => {
    const res = await apiClient.post<BaseApiResponse<{ prunedCount: number; retentionDays: number }>>('/events/prune', retentionDays ? { retentionDays } : {});
    return res.data;
  },

  // ==========================================
  // Persistence & Autoruns
  // ==========================================
  getPersistenceItems: async (includeSystem = false, refresh = false, signal?: AbortSignal): Promise<PersistenceItem[]> => {
    const res = await apiClient.get<PersistenceItem[]>(`/persistence?includeSystem=${includeSystem}&refresh=${refresh}`, { signal, timeout: 20000 });
    return res.data;
  },
  deletePersistenceItem: async (req: DeletePersistenceRequest): Promise<BaseApiResponse> => {
    const res = await apiClient.post<BaseApiResponse>('/persistence/delete', req);
    return res.data;
  },
  verifyPersistenceFile: async (path: string, bypassCache = true): Promise<DetailedFileVerification> => {
    const res = await apiClient.post<DetailedFileVerification>('/persistence/verify-file', { path, bypassCache }, { timeout: 20000 });
    return res.data;
  },

  // ==========================================
  // Personal Use Defense (Peripherals & Stealer Shield)
  // ==========================================
  getPersonalDefenseStatus: async (signal?: AbortSignal): Promise<PersonalDefenseStatus> => {
    const res = await apiClient.get<PersonalDefenseStatus>('/personaldefense/status', { signal });
    return res.data;
  },
  wipeClipboard: async (): Promise<BaseApiResponse> => {
    const res = await apiClient.post<BaseApiResponse>('/personaldefense/clipboard/wipe');
    return res.data;
  },
  lockWorkstation: async (): Promise<BaseApiResponse> => {
    const res = await apiClient.post<BaseApiResponse>('/personaldefense/lock-workstation');
    return res.data;
  },

  // ==========================================
  // Phase 4: Local AI Security Analyst (Read-Only)
  // ==========================================
  getAiStatus: async (signal?: AbortSignal): Promise<AiStatusResponse> => {
    const res = await apiClient.get<AiStatusResponse>('/ai/status', { signal, timeout: 15000 });
    return res.data;
  },
  getAiTargets: async (signal?: AbortSignal): Promise<AiInvestigationTargetsResponse> => {
    const res = await apiClient.get<AiInvestigationTargetsResponse>('/ai/targets', { signal });
    return res.data;
  },
  analyzeWithAi: async (req: { incidentId?: string; eventId?: string; includeLiveContext?: boolean }): Promise<AiAnalysisResponse> => {
    const res = await apiClient.post<AiAnalysisResponse>('/ai/analyze', req, { timeout: 125000 });
    return res.data;
  },
  generateAiReport: async (req: { incidentId?: string; eventId?: string; includeLiveContext?: boolean }): Promise<AiSecurityReportResponse> => {
    const res = await apiClient.post<AiSecurityReportResponse>('/ai/report', req, { timeout: 125000 });
    return res.data;
  },
  chatWithAi: async (req: {
    question: string;
    incidentId?: string;
    eventId?: string;
    history?: Array<{ role: 'user' | 'assistant'; content: string }>;
  }): Promise<AiChatResponse> => {
    const res = await apiClient.post<AiChatResponse>('/ai/chat', req, { timeout: 125000 });
    return res.data;
  }
};
