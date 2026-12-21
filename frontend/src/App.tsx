import React, { useState, useEffect, useCallback } from 'react';
import { Sidebar } from './components/common/Sidebar';
import type { NavView } from './components/common/Sidebar';
import { Header } from './components/common/Header';
import { OverviewView } from './components/dashboard/OverviewView';
import { ProcessesView } from './components/processes/ProcessesView';
import { NetworkView } from './components/network/NetworkView';
import { GlobalMapView } from './components/map/GlobalMapView';
import { PersistenceView } from './components/persistence/PersistenceView';
import { SpywareView } from './components/spyware/SpywareView';
import { VaultView } from './components/vault/VaultView';
import { PeripheralsView } from './components/peripherals/PeripheralsView';
import { StealerTrapsView } from './components/stealer/StealerTrapsView';
import { AiAnalystView } from './components/ai/AiAnalystView';
import { SettingsModal } from './components/vault/SettingsModal';
import { ThreatWarningModal } from './components/common/ThreatWarningModal';
import { TestingLabModal } from './components/common/TestingLabModal';
import { useTelemetryWs } from './hooks/useTelemetryWs';
import { api } from './services/api';
import { ThemeProvider } from './context/ThemeContext';
import type {
  ProcessDto,
  SocketConnection,
  FirewallRule,
  PersistenceItem,
  SpywareSuspicion,
  MemoryThreatRecord,
  IncidentRecord,
  TelemetryEnvelope,
  InteractiveThreatPayload,
  ThreatNeutralizedPayload,
  CaptureStatusPayload
} from './types';

const AppContent: React.FC = () => {
  const [currentView, setCurrentView] = useState<NavView>('overview');
  const [isSettingsOpen, setIsSettingsOpen] = useState(false);
  const [isTestingLabOpen, setIsTestingLabOpen] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);

  // Core Data States
  const [processes, setProcesses] = useState<ProcessDto[]>([]);
  const [connections, setConnections] = useState<SocketConnection[]>([]);
  const [rules, setRules] = useState<FirewallRule[]>([]);
  const [persistenceItems, setPersistenceItems] = useState<PersistenceItem[]>([]);
  const [includeSystemTasks, setIncludeSystemTasks] = useState(false);
  const [isPersistenceLoading, setIsPersistenceLoading] = useState(false);
  const [keyloggers, setKeyloggers] = useState<SpywareSuspicion[]>([]);
  const [screenCaptures, setScreenCaptures] = useState<SpywareSuspicion[]>([]);
  const [memoryThreats, setMemoryThreats] = useState<MemoryThreatRecord[]>([]);
  const [spywareCapabilities, setSpywareCapabilities] = useState<{
    keyloggerDetection: string;
    screenCaptureDetection: string;
    memoryScanner: string;
  } | undefined>(undefined);
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [interactiveThreat, setInteractiveThreat] = useState<InteractiveThreatPayload | null>(null);
  const [neutralizedThreats, setNeutralizedThreats] = useState<ThreatNeutralizedPayload[]>([]);
  const [activeCapture, setActiveCapture] = useState<CaptureStatusPayload | null>(null);

  const fetchPersistence = useCallback(async (includeSys: boolean, forceRefresh = false) => {
    setIsPersistenceLoading(true);
    try {
      const items = await api.getPersistenceItems(includeSys, forceRefresh);
      setPersistenceItems(items);
    } catch (err) {
      console.error('Failed to load persistence items', err);
    } finally {
      setIsPersistenceLoading(false);
    }
  }, []);

  // WebSocket Telemetry Hook with Event Dispatcher
  const handleWebSocketEvent = useCallback((envelope: TelemetryEnvelope) => {
    if (envelope.type === 'ADMIN_ALERT') {
      api.getIncidents().then(setIncidents).catch(() => { });
    } else if (envelope.type === 'CAPTURE_STATUS') {
      const cap = envelope.payload as CaptureStatusPayload;
      setActiveCapture(cap?.active ? cap : null);
    } else if (envelope.type === 'AUDIO_READY') {
      setIncidents((prev) =>
        prev.map((inc) =>
          inc.id === envelope.payload.incidentId
            ? { ...inc, audioStatus: 'Ready', audioDurationSeconds: envelope.payload.audioDurationSeconds }
            : inc
        )
      );
    } else if (envelope.type === 'SPYWARE_ALERT') {
      api.getSpywareTelemetry().then((res) => {
        setKeyloggers(res.keyloggers || []);
        setScreenCaptures(res.screenCaptures || []);
        setMemoryThreats(res.memoryInjections || []);
        if (res.capabilities) setSpywareCapabilities(res.capabilities);
      }).catch(() => { });
    } else if (envelope.type === 'PERSISTENCE_ALERT') {
      fetchPersistence(includeSystemTasks, true);
    } else if (envelope.type === 'INTERACTIVE_WARNING_POPUP') {
      setInteractiveThreat(envelope.payload);
    } else if (envelope.type === 'THREAT_NEUTRALIZED' || envelope.type === 'RANSOMWARE_BLOCKED' || envelope.type === 'STEALER_BLOCKED') {
      const p = envelope.payload || {};
      const simTag = p.isSimulation ? '[SIMULATION] ' : '';
      setNeutralizedThreats((prev) => [{
        ...p,
        processName: `${simTag}${p.processName || 'Unknown'}`,
        action: p.action || 'ALERTED',
        reason: p.reason || p.details || p.targetFile || 'Security alert recorded.',
        timestamp: p.timestamp || envelope.timestamp || new Date().toISOString()
      }, ...prev.slice(0, 4)]);
    } else if (envelope.type === 'BADUSB_ALERT') {
      const p = envelope.payload || {};
      const simTag = p.isSimulation ? '[SIMULATION] ' : '';
      setNeutralizedThreats((prev) => [{
        pid: 0,
        processName: `${simTag}${p.vendorName || p.deviceId || 'USB HID Keyboard'}`,
        action: p.action || 'ALERTED',
        reason: p.details || p.risk || 'New HID keyboard device detected via Win32 enumeration.',
        timestamp: envelope.timestamp || new Date().toISOString()
      }, ...prev.slice(0, 4)]);
    } else if (envelope.type === 'THREAT_DECISION_EXECUTED') {
      setInteractiveThreat((prev) => prev && prev.pid === envelope.payload.pid ? null : prev);
    }
  }, [includeSystemTasks, fetchPersistence]);

  const { isConnected, events } = useTelemetryWs(handleWebSocketEvent);

  // Fast-polling for dynamic process and network telemetry
  const loadDynamicTelemetry = useCallback(async () => {
    try {
      const [procs, conns] = await Promise.allSettled([
        api.getProcesses(),
        api.getActiveConnections()
      ]);
      if (procs.status === 'fulfilled') setProcesses(procs.value);
      if (conns.status === 'fulfilled') setConnections(conns.value);
    } catch { }
  }, []);

  // Fetch all initial data
  const loadAllData = useCallback(async () => {
    try {
      setIsRefreshing(true);
      fetchPersistence(includeSystemTasks, false);
      const [procs, conns, fwRules, spyware, incs] = await Promise.allSettled([
        api.getProcesses(),
        api.getActiveConnections(),
        api.getFirewallRules(),
        api.getSpywareTelemetry(),
        api.getIncidents()
      ]);

      if (procs.status === 'fulfilled') setProcesses(procs.value);
      if (conns.status === 'fulfilled') setConnections(conns.value);
      if (fwRules.status === 'fulfilled') setRules(fwRules.value);
      if (spyware.status === 'fulfilled') {
        setKeyloggers(spyware.value.keyloggers || []);
        setScreenCaptures(spyware.value.screenCaptures || []);
        setMemoryThreats(spyware.value.memoryInjections || []);
        if (spyware.value.capabilities) setSpywareCapabilities(spyware.value.capabilities);
      }
      if (incs.status === 'fulfilled') setIncidents(incs.value);
    } finally {
      setIsRefreshing(false);
    }
  }, [includeSystemTasks, fetchPersistence]);

  useEffect(() => {
    loadAllData();
    const interval = setInterval(loadDynamicTelemetry, 4000);
    return () => clearInterval(interval);
  }, [loadAllData, loadDynamicTelemetry]);

  // When navigating to persistence view, make sure it is populated
  useEffect(() => {
    if (currentView === 'persistence' && persistenceItems.length === 0 && !isPersistenceLoading) {
      fetchPersistence(includeSystemTasks, false);
    }
  }, [currentView, persistenceItems.length, isPersistenceLoading, includeSystemTasks, fetchPersistence]);

  const viewHeaders: Record<NavView, { title: string; subtitle: string }> = {
    overview: {
      title: 'Security Overview',
      subtitle: 'Live host telemetry, threat detection, and process auditing'
    },
    processes: {
      title: 'Process Explorer',
      subtitle: 'Win32 process tree, token elevation inspection, and SHA-256 whitelisting'
    },
    network: {
      title: 'Network Monitor & Firewall',
      subtitle: 'Live TCP/UDP socket table and Windows Advanced Firewall control'
    },
    map: {
      title: 'Global Threat & Connection Map',
      subtitle: 'Real-time geographic socket telemetry, continuous egress arcs, and cyber radar surveillance'
    },
    persistence: {
      title: 'Autoruns & Persistence Monitor',
      subtitle: 'Sysinternals Autoruns inspection of Registry Run keys, Startup folders, Tasks, and WMI consumers'
    },
    spyware: {
      title: 'Anti-Spyware Shield',
      subtitle: 'User-mode remote-admin heuristics and virtual memory injection scanning'
    },
    vault: {
      title: 'Forensic Incident Vault',
      subtitle: 'Tamper-evident local repository for encrypted incident metadata and consented media'
    },
    peripherals: {
      title: 'Physical & Peripheral Hardware Security',
      subtitle: 'Windows ConsentStore webcam/mic monitor, USB HID enumeration, and opt-in clipboard protection'
    },
    stealer: {
      title: 'Anti-InfoStealer & Ransomware Canary Fortress',
      subtitle: 'File system tripwires guarding browser DPAPI keys, session cookies, and multi-folder honeypot canaries'
    },
    ai: {
      title: 'AI Security Analyst',
      subtitle: 'Local-only Ollama alert explanation, incident correlation, MITRE context, and advisory investigation chat'
    }
  };

  const elevatedCount = processes.filter((p) => p.isElevated).length;
  const totalSpywareCount = keyloggers.length + screenCaptures.length + memoryThreats.length;

  return (
    <div className="relative flex h-screen bg-[#fff3f9] dark:bg-[#0c0612] text-slate-900 dark:text-pink-50 overflow-hidden font-sans transition-colors duration-200">
      {/* Silky Flowing Pink Ribbon Background Artwork (pure CSS gradients + SVG, zero GPU blur filters) */}
      <div
        className="pointer-events-none select-none absolute inset-0 z-0 overflow-hidden"
        aria-hidden="true"
        style={{
          backgroundImage:
            'radial-gradient(ellipse 45% 35% at 35% 0%, rgba(244, 114, 182, 0.24), transparent 70%), radial-gradient(ellipse 40% 45% at 95% 40%, rgba(232, 121, 249, 0.18), transparent 70%), radial-gradient(ellipse 50% 35% at 70% 100%, rgba(244, 114, 182, 0.22), transparent 70%)'
        }}
      >
        {/* Flowing Silk Ribbon Waves SVG */}
        <svg
          className="absolute inset-0 w-full h-full opacity-90 dark:opacity-20"
          viewBox="0 0 1440 900"
          preserveAspectRatio="none"
          xmlns="http://www.w3.org/2000/svg"
        >
          <defs>
            <linearGradient id="ifxTopRibbon" x1="0%" y1="0%" x2="100%" y2="30%">
              <stop offset="0%" stopColor="#fdf2f8" stopOpacity="0.1" />
              <stop offset="35%" stopColor="#fbcfe8" stopOpacity="0.72" />
              <stop offset="70%" stopColor="#f472b6" stopOpacity="0.48" />
              <stop offset="100%" stopColor="#fce7f3" stopOpacity="0.2" />
            </linearGradient>
            <linearGradient id="ifxTopRibbonHighlight" x1="10%" y1="0%" x2="95%" y2="40%">
              <stop offset="0%" stopColor="#ffffff" stopOpacity="0.65" />
              <stop offset="50%" stopColor="#f9a8d4" stopOpacity="0.55" />
              <stop offset="100%" stopColor="#ec4899" stopOpacity="0.18" />
            </linearGradient>
            <linearGradient id="ifxBottomRibbon" x1="0%" y1="100%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#fce7f3" stopOpacity="0.2" />
              <stop offset="45%" stopColor="#f9a8d4" stopOpacity="0.58" />
              <stop offset="80%" stopColor="#ec4899" stopOpacity="0.34" />
              <stop offset="100%" stopColor="#fbcfe8" stopOpacity="0.45" />
            </linearGradient>
          </defs>

          {/* Upper sweeping silk ribbon */}
          <path
            d="M-60,210 C220,255 470,195 760,95 C1010,8 1220,-18 1500,45 L1500,-40 L-60,-40 Z"
            fill="url(#ifxTopRibbon)"
          />
          <path
            d="M120,225 C430,235 660,155 960,68 C1175,6 1340,22 1500,72 L1500,145 C1310,92 1140,86 920,152 C630,238 395,280 120,225 Z"
            fill="url(#ifxTopRibbonHighlight)"
          />

          {/* Lower-right sweeping silk ribbon */}
          <path
            d="M340,920 C620,865 880,765 1120,640 C1265,565 1375,545 1500,560 L1500,920 Z"
            fill="url(#ifxBottomRibbon)"
          />
          <path
            d="M540,920 C795,882 1030,805 1245,705 C1345,658 1430,645 1500,660 L1500,745 C1390,725 1280,750 1140,810 C945,892 750,922 540,920 Z"
            fill="url(#ifxTopRibbonHighlight)"
            opacity="0.7"
          />
        </svg>
      </div>

      {/* Left Sidebar */}
      <Sidebar
        currentView={currentView}
        onSelectView={setCurrentView}
        isConnected={isConnected}
        alertCount={incidents.length + totalSpywareCount}
        counts={{
          processes: elevatedCount,
          network: connections.length,
          persistence: persistenceItems.length,
          spyware: totalSpywareCount,
          vault: incidents.length
        }}
      />

      {/* Main Content Area */}
      <div className="relative z-10 flex-1 flex flex-col h-screen overflow-hidden">
        <Header
          title={viewHeaders[currentView].title}
          subtitle={viewHeaders[currentView].subtitle}
          onOpenSettings={() => setIsSettingsOpen(true)}
          onRefresh={loadAllData}
          isRefreshing={isRefreshing}
          activeCapture={activeCapture}
        />

        <main className="ifx-main-surface flex-1 overflow-y-auto px-6 pt-5 pb-4 bg-transparent">
          {currentView === 'overview' && (
            <OverviewView
              processCount={processes.length}
              elevatedCount={elevatedCount}
              connectionCount={connections.length}
              blockedCount={rules.length}
              spywareCount={totalSpywareCount}
              vaultCount={incidents.length}
              events={events}
              onNavigate={setCurrentView}
            />
          )}

          {currentView === 'processes' && (
            <ProcessesView
              processes={processes}
              onRefresh={loadAllData}
            />
          )}

          {currentView === 'network' && (
            <NetworkView
              connections={connections}
              rules={rules}
              onRefresh={loadAllData}
            />
          )}

          {currentView === 'map' && (
            <GlobalMapView
              connections={connections}
              onRefresh={loadAllData}
            />
          )}

          {currentView === 'persistence' && (
            <PersistenceView
              items={persistenceItems}
              onRefresh={() => fetchPersistence(includeSystemTasks, true)}
              includeSystemTasks={includeSystemTasks}
              isLoading={isPersistenceLoading}
              onToggleIncludeSystem={(val) => {
                setIncludeSystemTasks(val);
                fetchPersistence(val, false);
              }}
            />
          )}

          {currentView === 'spyware' && (
            <SpywareView
              keyloggers={keyloggers}
              screenCaptures={screenCaptures}
              memoryThreats={memoryThreats}
              capabilities={spywareCapabilities}
              onRefresh={loadAllData}
            />
          )}

          {currentView === 'vault' && (
            <VaultView
              incidents={incidents}
              onRefresh={loadAllData}
            />
          )}

          {currentView === 'peripherals' && (
            <PeripheralsView />
          )}

          {currentView === 'stealer' && (
            <StealerTrapsView />
          )}

          {currentView === 'ai' && (
            <AiAnalystView />
          )}
        </main>
      </div>

      {/* Settings Modal */}
      <SettingsModal
        isOpen={isSettingsOpen}
        onClose={() => setIsSettingsOpen(false)}
        onSettingsSaved={loadAllData}
      />

      {/* Security Testing Lab Modal */}
      <TestingLabModal
        isOpen={isTestingLabOpen}
        onClose={() => setIsTestingLabOpen(false)}
      />

      {/* Interactive Threat Warning & Autonomous Defense Modal */}
      <ThreatWarningModal
        interactiveThreat={interactiveThreat}
        onDecision={async (action) => {
          if (!interactiveThreat) return;
          try {
            await api.sendThreatDecision({
              pid: interactiveThreat.pid,
              action,
              executablePath: interactiveThreat.executablePath,
              threatType: interactiveThreat.threatType,
            });
          } finally {
            setInteractiveThreat(null);
            loadAllData();
          }
        }}
        neutralizedThreats={neutralizedThreats}
        onDismissNeutralized={(idx) =>
          setNeutralizedThreats((prev) => prev.filter((_, i) => i !== idx))
        }
      />
    </div>
  );
};

export const App: React.FC = () => {
  return (
    <ThemeProvider>
      <AppContent />
    </ThemeProvider>
  );
};

export default App;
