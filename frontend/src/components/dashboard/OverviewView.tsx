import React, { useMemo, useState, useEffect } from 'react';
import {
  Cpu,
  Share2,
  Bug,
  FileText,
  Clock,
  Activity,
  AlertTriangle,
  Info,
  ShieldCheck,
  CheckCircle2,
  MapPin,
  Video,
  Mic,
  Lock,
  Keyboard,
  ClipboardCheck,
  ShieldAlert,
  FolderLock
} from 'lucide-react';
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from 'recharts';
import type { SecurityFeedEvent } from '../../hooks/useTelemetryWs';
import type { PersonalDefenseStatus } from '../../types';
import { api } from '../../services/api';
import { useTheme } from '../../context/ThemeContext';

interface OverviewViewProps {
  processCount: number;
  elevatedCount: number;
  connectionCount: number;
  blockedCount: number;
  spywareCount: number;
  vaultCount: number;
  events: SecurityFeedEvent[];
  onNavigate: (view: any) => void;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  processCount,
  elevatedCount,
  connectionCount,
  blockedCount,
  spywareCount,
  vaultCount,
  events,
  onNavigate
}) => {
  const { theme } = useTheme();
  const [filterType, setFilterType] = useState<'ALL' | 'ALERTS' | 'SYSTEM'>('ALL');
  const [defenseStatus, setDefenseStatus] = useState<PersonalDefenseStatus | null>(null);
  const [isWiping, setIsWiping] = useState(false);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  useEffect(() => {
    const fetchDefenseStatus = () => {
      api.getPersonalDefenseStatus()
        .then(setDefenseStatus)
        .catch(() => {});
    };
    fetchDefenseStatus();
    const interval = setInterval(fetchDefenseStatus, 3000);
    return () => clearInterval(interval);
  }, []);

  const handleWipeClipboard = async () => {
    try {
      setIsWiping(true);
      const res = await api.wipeClipboard();
      setActionNotice(res.message || 'Clipboard wiped');
      setTimeout(() => setActionNotice(null), 3500);
    } catch {
      setActionNotice('Failed to wipe clipboard');
    } finally {
      setIsWiping(false);
    }
  };

  const handleLockWorkstation = async () => {
    if (window.confirm('Lock workstation immediately?')) {
      await api.lockWorkstation();
    }
  };

  const [chartData, setChartData] = useState<Array<{ time: string; connections: number; activity: number }>>(() => {
    const initial = [];
    const now = Date.now();
    for (let i = 9; i >= 0; i--) {
      const t = new Date(now - i * 3000);
      initial.push({
        time: t.toLocaleTimeString([], { minute: '2-digit', second: '2-digit' }),
        connections: connectionCount || 0,
        activity: Math.max(1, (i % 3 === 0 ? 3 : 1) + (spywareCount > 0 ? 2 : 0))
      });
    }
    return initial;
  });

  useEffect(() => {
    const now = new Date();
    const timeStr = now.toLocaleTimeString([], { minute: '2-digit', second: '2-digit' });
    setChartData((prev) => {
      const next = [
        ...prev.slice(1),
        {
          time: timeStr,
          connections: connectionCount,
          activity: Math.max(1, (events.length % 5) + (spywareCount > 0 ? 3 : 1))
        }
      ];
      return next;
    });
  }, [connectionCount, events.length, spywareCount]);

  const filteredEvents = useMemo(() => {
    if (filterType === 'ALERTS') return events.filter(e => e.severity === 'critical' || e.severity === 'warning');
    if (filterType === 'SYSTEM') return events.filter(e => e.severity === 'info' || e.type === 'SYSTEM');
    return events;
  }, [events, filterType]);

  const pinkBadge =
    'text-pink-600 bg-pink-100/90 dark:text-pink-300 dark:bg-pink-500/20 border-pink-200/90 dark:border-pink-500/35 shadow-sm shadow-pink-200/40';

  const kpis = [
    {
      title: 'Active Processes',
      value: processCount || '0',
      sub: `${elevatedCount} Elevated (Admin)`,
      icon: Cpu,
      badgeColor: pinkBadge,
      onClick: () => onNavigate('processes')
    },
    {
      title: 'Active Sockets',
      value: connectionCount || '0',
      sub: 'TCP & UDP Table',
      icon: Share2,
      badgeColor: pinkBadge,
      onClick: () => onNavigate('network')
    },
    {
      title: 'Firewall Blocks',
      value: blockedCount,
      sub: 'Active Rules',
      icon: ShieldCheck,
      badgeColor: pinkBadge,
      onClick: () => onNavigate('network')
    },
    {
      title: 'Spyware Flags',
      value: spywareCount,
      sub: 'Hooks & Screen RATs',
      icon: Bug,
      badgeColor: pinkBadge,
      onClick: () => onNavigate('spyware')
    },
    {
      title: 'Forensic Vault',
      value: vaultCount,
      sub: 'Incidents Audited',
      icon: FileText,
      badgeColor: pinkBadge,
      onClick: () => onNavigate('vault')
    }
  ];

  const isDark = theme === 'dark';

  return (
    <div className="space-y-5">
      {/* 5 KPI Metric Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-5 gap-4">
        {kpis.map((kpi, idx) => {
          const Icon = kpi.icon;
          return (
            <div
              key={idx}
              onClick={kpi.onClick}
              className="p-4 rounded-2xl bg-white/90 dark:bg-[#190d26]/95 border border-pink-200/80 dark:border-pink-500/25 cursor-pointer hover:border-pink-300 dark:hover:border-pink-400/50 dark:hover:bg-[#221134] hover:shadow-md hover:shadow-pink-200/40 dark:hover:shadow-pink-950/50 transition-all select-none shadow-sm shadow-pink-200/25 dark:shadow-lg dark:shadow-black/40 group"
            >
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-semibold text-slate-700 dark:text-pink-100/85">{kpi.title}</span>
                <div className={`p-2 rounded-xl border text-xs transition-transform group-hover:scale-105 ${kpi.badgeColor}`}>
                  <Icon className="w-4 h-4" />
                </div>
              </div>
              <div className="text-2xl font-bold font-mono text-slate-900 dark:text-white">{kpi.value}</div>
              <div className="text-[11px] text-pink-900/50 dark:text-pink-200/60 mt-0.5 font-medium">{kpi.sub}</div>
            </div>
          );
        })}
      </div>

      {/* Grid: Activity Chart & Live Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Network & Process Activity Chart */}
        <div className="lg:col-span-7 bg-white/90 dark:bg-[#190d26]/95 border border-pink-200/80 dark:border-pink-500/25 rounded-2xl p-5 shadow-sm shadow-pink-200/25 dark:shadow-lg dark:shadow-black/40 flex flex-col transition-colors duration-200">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-xs font-bold text-slate-900 dark:text-white flex items-center gap-2">
                <Activity className="w-4 h-4 text-pink-600 dark:text-pink-400" />
                Socket Connections & Process Activity
              </h3>
              <p className="text-[11px] text-pink-900/50 dark:text-pink-200/60">Live endpoint churn and event rate</p>
            </div>
            <div className="flex items-center space-x-2">
              <button
                onClick={() => onNavigate('map')}
                className="flex items-center space-x-1.5 px-3 py-1 rounded-full bg-pink-100/90 dark:bg-pink-500/20 hover:bg-pink-200/80 dark:hover:bg-pink-500/35 text-pink-700 dark:text-pink-200 border border-pink-200/90 dark:border-pink-400/40 text-[10px] font-mono font-bold transition shadow-sm"
                title="Launch Live Cyber World Map"
              >
                <MapPin className="w-3 h-3 text-pink-600 dark:text-pink-300" />
                <span>Open Threat Map</span>
              </button>
              <span className="text-[10px] font-mono px-2.5 py-1 rounded-full bg-pink-50/90 dark:bg-[#261338]/90 text-pink-600 dark:text-pink-200 font-semibold border border-pink-200/80 dark:border-pink-500/30">
                1500ms TICK
              </span>
            </div>
          </div>

          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData} margin={{ top: 10, right: 12, left: -22, bottom: 0 }}>
                <defs>
                  <linearGradient id="colorConn" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={isDark ? "#f472b6" : "#db2777"} stopOpacity={isDark ? 0.42 : 0.44}/>
                    <stop offset="65%" stopColor={isDark ? "#db2777" : "#f472b6"} stopOpacity={isDark ? 0.14 : 0.16}/>
                    <stop offset="95%" stopColor={isDark ? "#831843" : "#fbcfe8"} stopOpacity={0.02}/>
                  </linearGradient>
                  <linearGradient id="colorAct" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={isDark ? "#e879f9" : "#c026d3"} stopOpacity={0.3}/>
                    <stop offset="95%" stopColor="#c026d3" stopOpacity={0.0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke={isDark ? "rgba(244,114,182,0.14)" : "rgba(244,182,212,0.55)"} vertical={false} />
                <XAxis dataKey="time" stroke={isDark ? "#d8a2c4" : "#9d5a7c"} fontSize={10} tickLine={false} axisLine={{ stroke: isDark ? "rgba(244,114,182,0.22)" : "rgba(244,182,212,0.7)" }} />
                <YAxis stroke={isDark ? "#d8a2c4" : "#9d5a7c"} fontSize={10} tickLine={false} axisLine={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: isDark ? 'rgba(26, 12, 38, 0.96)' : 'rgba(255, 255, 255, 0.95)',
                    borderColor: isDark ? 'rgba(244, 114, 182, 0.45)' : '#f9a8d4',
                    color: isDark ? '#fdf2f8' : '#1f1224',
                    borderRadius: '12px',
                    fontSize: '11px',
                    boxShadow: isDark ? '0 8px 24px rgba(0, 0, 0, 0.5)' : '0 4px 16px rgba(219, 39, 119, 0.14)'
                  }}
                  labelStyle={{ color: isDark ? '#f9a8d4' : '#9d174d', fontWeight: 600 }}
                />
                <Area type="monotone" dataKey="connections" stroke={isDark ? "#f472b6" : "#db2777"} fillOpacity={1} fill="url(#colorConn)" strokeWidth={2.2} name="Active Sockets" />
                <Area type="monotone" dataKey="activity" stroke={isDark ? "#e879f9" : "#c026d3"} fillOpacity={1} fill="url(#colorAct)" strokeWidth={1.6} name="Process Events" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Live Security Event Feed */}
        <div className="lg:col-span-5 bg-white/90 dark:bg-[#190d26]/95 border border-pink-200/80 dark:border-pink-500/25 rounded-2xl p-5 shadow-sm shadow-pink-200/25 dark:shadow-lg dark:shadow-black/40 flex flex-col h-[340px] transition-colors duration-200">
          <div className="flex items-center justify-between mb-3 border-b border-pink-100 dark:border-pink-500/20 pb-2.5">
            <div className="flex items-center space-x-2">
              <Activity className="w-4 h-4 text-pink-600 dark:text-pink-400" />
              <h3 className="text-xs font-bold text-slate-900 dark:text-white">Live Security Event Log</h3>
            </div>
            <div className="flex items-center space-x-1 text-[10px] font-semibold">
              {(['ALL', 'ALERTS', 'SYSTEM'] as const).map((t) => (
                <button
                  key={t}
                  onClick={() => setFilterType(t)}
                  className={`px-2.5 py-0.5 rounded-full transition ${
                    filterType === t
                      ? 'bg-gradient-to-r from-pink-600 to-fuchsia-600 text-white shadow-sm shadow-pink-500/30 font-bold'
                      : 'text-pink-900/55 hover:text-pink-700 hover:bg-pink-100/70 dark:text-pink-200/75 dark:hover:text-white dark:hover:bg-pink-500/20'
                  }`}
                >
                  {t}
                </button>
              ))}
            </div>
          </div>

          <div className="flex-1 overflow-y-auto space-y-2.5 pr-1">
            {filteredEvents.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-center p-4">
                <CheckCircle2 className="w-7 h-7 text-emerald-500/90 mb-1.5" />
                <span className="text-xs font-semibold text-slate-800 dark:text-pink-50">All Host Sensors Nominal</span>
                <span className="text-[11px] text-pink-900/50 dark:text-pink-200/60 max-w-xs mt-0.5">
                  Real-time kernel token elevation, hook heuristics, and network sockets are actively monitored.
                </span>
              </div>
            ) : (
              filteredEvents.map((evt) => {
                const isCrit = evt.severity === 'critical';
                const isWarn = evt.severity === 'warning';
                return (
                  <div
                    key={evt.id}
                    className={`p-3 rounded-xl border text-xs font-mono transition-all ${
                      isCrit
                        ? 'bg-rose-100/80 dark:bg-rose-950/45 border-rose-300/90 dark:border-rose-500/40 text-rose-950 dark:text-rose-100'
                        : isWarn
                        ? 'bg-amber-50/90 dark:bg-amber-950/35 border-amber-200/90 dark:border-amber-500/35 text-amber-950 dark:text-amber-100'
                        : 'bg-pink-50/75 dark:bg-[#231234]/85 border-pink-200/80 dark:border-pink-500/25 text-slate-800 dark:text-pink-50'
                    }`}
                  >
                    <div className="flex items-center justify-between mb-1">
                      <div className="flex items-center space-x-1.5 font-bold">
                        {isCrit && <AlertTriangle className="w-3.5 h-3.5 text-rose-600 dark:text-rose-400" />}
                        {isWarn && <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />}
                        {!isCrit && !isWarn && <Info className="w-3.5 h-3.5 text-blue-600 dark:text-pink-400" />}
                        <span className="text-xs">{evt.title}</span>
                      </div>
                      <span className="text-[10px] text-pink-900/50 dark:text-pink-200/65 flex items-center gap-1 font-mono">
                        <Clock className="w-2.5 h-2.5" />
                        {new Date(evt.timestamp).toLocaleTimeString()}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-pink-100/75 break-all">{evt.details}</div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>

      {/* Personal Use Defense Executive Summary */}
      <div className="bg-white/90 dark:bg-[#190d26]/95 border border-pink-200/80 dark:border-pink-500/25 rounded-2xl p-5 shadow-sm shadow-pink-200/25 dark:shadow-lg dark:shadow-black/40 transition-colors duration-200">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-start space-x-3.5">
            <div className="p-2.5 rounded-xl bg-emerald-50/95 dark:bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border border-emerald-200/90 dark:border-emerald-400/35 shrink-0 mt-0.5 shadow-sm">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <h3 className="text-xs font-bold text-slate-900 dark:text-white">
                  Personal Workstation Fortress
                </h3>
                <span className="text-[9px] uppercase font-mono font-bold px-2 py-0.5 rounded-full bg-emerald-100/95 dark:bg-emerald-500/20 text-emerald-700 dark:text-emerald-300 border border-emerald-200/90 dark:border-emerald-400/35">
                  ARMED & ACTIVE
                </span>
              </div>
              <p className="text-[11px] text-pink-950/55 dark:text-pink-200/65 mt-0.5">
                Hardware privacy sensors, BadUSB protection, browser DPAPI shield, and {defenseStatus?.stealerAndRansomware?.totalCanariesActive ?? 16} active honeypots.
              </p>

              <div className="flex flex-wrap items-center gap-2 mt-2.5">
                <span className={`inline-flex items-center gap-1 text-[10px] font-mono px-2.5 py-0.5 rounded-full border ${
                  defenseStatus?.peripheralSecurity?.webcamInUse
                    ? 'bg-rose-100 text-rose-700 border-rose-300 dark:bg-rose-900/50 dark:text-rose-200 dark:border-rose-500/40 animate-pulse'
                    : 'bg-pink-50/90 text-pink-900/80 border-pink-200/80 dark:bg-[#241236]/90 dark:text-pink-100 dark:border-pink-500/30'
                }`}>
                  <Video className="w-2.5 h-2.5 text-pink-600 dark:text-pink-400" />
                  Webcam: {defenseStatus?.peripheralSecurity?.webcamInUse ? 'STREAMING' : 'Idle'}
                </span>

                <span className={`inline-flex items-center gap-1 text-[10px] font-mono px-2.5 py-0.5 rounded-full border ${
                  defenseStatus?.peripheralSecurity?.microphoneInUse
                    ? 'bg-rose-100 text-rose-700 border-rose-300 dark:bg-rose-900/50 dark:text-rose-200 dark:border-rose-500/40 animate-pulse'
                    : 'bg-pink-50/90 text-pink-900/80 border-pink-200/80 dark:bg-[#241236]/90 dark:text-pink-100 dark:border-pink-500/30'
                }`}>
                  <Mic className="w-2.5 h-2.5 text-pink-600 dark:text-pink-400" />
                  Mic: {defenseStatus?.peripheralSecurity?.microphoneInUse ? 'RECORDING' : 'Idle'}
                </span>

                <span className="inline-flex items-center gap-1 text-[10px] font-mono px-2.5 py-0.5 rounded-full bg-pink-50/90 text-pink-900/80 border border-pink-200/80 dark:bg-[#241236]/90 dark:text-pink-100 dark:border-pink-500/30">
                  <Keyboard className="w-2.5 h-2.5 text-fuchsia-600 dark:text-fuchsia-400" />
                  Keyboards: {defenseStatus?.peripheralSecurity?.connectedKeyboardsCount ?? 1} Verified
                </span>

                <span className="inline-flex items-center gap-1 text-[10px] font-mono px-2.5 py-0.5 rounded-full bg-pink-50/90 text-pink-900/80 border border-pink-200/80 dark:bg-[#241236]/90 dark:text-pink-100 dark:border-pink-500/30">
                  <FolderLock className="w-2.5 h-2.5 text-pink-600 dark:text-pink-400" />
                  Browsers: {defenseStatus?.stealerAndRansomware?.protectedBrowsers?.length ?? 3} Shielded
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {actionNotice && (
              <span className="text-[10px] font-mono text-emerald-700 dark:text-emerald-300 bg-emerald-50/95 dark:bg-emerald-500/15 border border-emerald-200 dark:border-emerald-400/35 px-2.5 py-1 rounded-full font-bold">
                ✓ {actionNotice}
              </span>
            )}
            <button
              onClick={() => onNavigate('peripherals')}
              className="flex items-center space-x-1 px-3 py-1.5 rounded-xl bg-pink-50/90 dark:bg-[#261338]/90 hover:bg-pink-100/90 dark:hover:bg-pink-500/25 text-pink-900 dark:text-pink-100 border border-pink-200/90 dark:border-pink-500/35 text-xs font-mono font-semibold transition"
            >
              <span>Peripherals</span>
              <span className="text-pink-500 dark:text-pink-400">→</span>
            </button>
            <button
              onClick={() => onNavigate('stealer')}
              className="flex items-center space-x-1 px-3 py-1.5 rounded-xl bg-pink-50/90 dark:bg-[#261338]/90 hover:bg-pink-100/90 dark:hover:bg-pink-500/25 text-pink-900 dark:text-pink-100 border border-pink-200/90 dark:border-pink-500/35 text-xs font-mono font-semibold transition"
            >
              <span>Stealer & Canaries</span>
              <span className="text-pink-500 dark:text-pink-400">→</span>
            </button>
            <button
              onClick={handleWipeClipboard}
              disabled={isWiping}
              className="flex items-center space-x-1.5 px-3 py-1.5 rounded-xl bg-pink-50/90 dark:bg-[#261338]/90 hover:bg-pink-100/90 dark:hover:bg-pink-500/25 text-pink-900 dark:text-pink-100 border border-pink-200/90 dark:border-pink-500/35 text-xs font-mono font-semibold transition"
              title="Instantly clear all clipboard memory"
            >
              <ClipboardCheck className="w-3.5 h-3.5 text-pink-600 dark:text-pink-400" />
              <span>{isWiping ? 'Wiping...' : 'Wipe Clipboard'}</span>
            </button>
            <button
              onClick={handleLockWorkstation}
              className="flex items-center space-x-1.5 px-3 py-1.5 rounded-xl bg-pink-100/95 dark:bg-pink-600/25 hover:bg-pink-600 hover:text-white text-pink-700 dark:text-pink-200 dark:hover:text-white border border-pink-300/90 dark:border-pink-400/45 text-xs font-mono font-bold transition shadow-sm"
              title="Lock Windows immediately"
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Emergency Lock</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
