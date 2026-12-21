import React, { useState } from 'react';
import {
  Keyboard,
  Monitor,
  Skull,
  ShieldCheck,
  RefreshCw,
  Cpu,
  CheckCircle2,
  Activity,
  Binary,
  Lock,
  Layers
} from 'lucide-react';
import type { SpywareSuspicion, MemoryThreatRecord } from '../../types';
import { api } from '../../services/api';

interface SpywareViewProps {
  keyloggers: SpywareSuspicion[];
  screenCaptures: SpywareSuspicion[];
  memoryThreats?: MemoryThreatRecord[];
  capabilities?: {
    keyloggerDetection: string;
    screenCaptureDetection: string;
    memoryScanner: string;
  };
  onRefresh: () => void;
}

export const SpywareView: React.FC<SpywareViewProps> = ({
  keyloggers,
  screenCaptures,
  memoryThreats = [],
  capabilities,
  onRefresh
}) => {
  const [activeFilter, setActiveFilter] = useState<'all' | 'keyboard' | 'screen' | 'memory'>('all');
  const [actionLoadingPid, setActionLoadingPid] = useState<number | null>(null);

  const handleKill = async (pid: number, processName: string) => {
    if (!window.confirm(`Immediately terminate suspected spyware process '${processName}' (PID: ${pid})?`)) return;
    try {
      setActionLoadingPid(pid);
      await api.killProcess(pid);
      alert(`Process '${processName}' (PID ${pid}) terminated successfully.`);
      onRefresh();
    } catch (err: any) {
      alert(err?.response?.data?.message || 'Failed to terminate process');
    } finally {
      setActionLoadingPid(null);
    }
  };

  const totalDetections = keyloggers.length + screenCaptures.length + memoryThreats.length;

  return (
    <div className="space-y-3 select-none">
      {/* Top Operations HUD & Filter Controls */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 shadow-xs dark:shadow-xl transition-colors duration-200">
        <div className="flex items-center space-x-3">
          <div className="flex items-center space-x-2">
            <span className="relative flex h-2.5 w-2.5">
              <span className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
                totalDetections > 0 ? 'bg-rose-400' : 'bg-emerald-400'
              }`}></span>
              <span className={`relative inline-flex rounded-full h-2.5 w-2.5 ${
                totalDetections > 0 ? 'bg-rose-500' : 'bg-emerald-500'
              }`}></span>
            </span>
            <span className="text-xs font-mono font-bold uppercase tracking-wider text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
              HEURISTIC ANTI-SPYWARE & RAT DEFENSE SENSORS
            </span>
          </div>

          <div className="h-4 w-px bg-slate-200 dark:bg-slate-800 hidden sm:block" />

          {/* Quick Filter Tabs */}
          <div className="flex items-center space-x-1 bg-slate-50 dark:bg-slate-950 p-1 rounded-xl border border-slate-200 dark:border-slate-800 text-[11px] font-mono">
            <button
              onClick={() => setActiveFilter('all')}
              className={`px-2.5 py-1 rounded-lg transition ${
                activeFilter === 'all'
                  ? 'bg-white dark:bg-slate-800 font-bold text-slate-900 dark:text-slate-100 shadow-2xs'
                  : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              All Sensors ({totalDetections})
            </button>
            <button
              onClick={() => setActiveFilter('keyboard')}
              className={`px-2.5 py-1 rounded-lg transition ${
                activeFilter === 'keyboard'
                  ? 'bg-rose-50 dark:bg-rose-500/20 font-bold text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 shadow-2xs'
                  : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Keyboard Hooks ({keyloggers.length})
            </button>
            <button
              onClick={() => setActiveFilter('screen')}
              className={`px-2.5 py-1 rounded-lg transition ${
                activeFilter === 'screen'
                  ? 'bg-amber-50 dark:bg-amber-500/20 font-bold text-amber-700 dark:text-amber-400 border border-amber-300 dark:border-amber-500/40 shadow-2xs'
                  : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Screen RATs ({screenCaptures.length})
            </button>
            <button
              onClick={() => setActiveFilter('memory')}
              className={`px-2.5 py-1 rounded-lg transition ${
                activeFilter === 'memory'
                  ? 'bg-purple-50 dark:bg-purple-500/20 font-bold text-purple-700 dark:text-purple-400 border border-purple-300 dark:border-purple-500/40 shadow-2xs'
                  : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              In-Memory Injections ({memoryThreats.length})
            </button>
          </div>
        </div>

        {/* Action Controls */}
        <div className="flex items-center space-x-2 text-xs font-mono">
          <button
            onClick={onRefresh}
            className="flex items-center space-x-1.5 px-3 py-1 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-300 font-semibold transition"
            title="Scan host processes now"
          >
            <RefreshCw className="w-3.5 h-3.5 text-slate-500" />
            <span>Rescan Host</span>
          </button>
        </div>
      </div>

      {/* Split Surveillance Panels */}
      <div className={`grid gap-4 ${activeFilter === 'all' ? 'grid-cols-1 xl:grid-cols-3' : 'grid-cols-1'}`}>
        {/* Panel 1: Keylogger & Raw Input Hook Monitor */}
        {(activeFilter === 'all' || activeFilter === 'keyboard') && (
          <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl p-4 shadow-xs dark:shadow-xl flex flex-col transition-colors duration-200">
            <div className="flex items-center justify-between mb-3 pb-2 border-b border-slate-100 dark:border-slate-800">
              <div className="flex items-center space-x-2">
                <Keyboard className="w-4 h-4 text-rose-600 dark:text-rose-400" />
                <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-900 dark:text-slate-100">
                  Keyboard Hook Monitor
                </h3>
              </div>
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded-md font-bold ${
                keyloggers.length > 0
                  ? 'bg-rose-100 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/30'
                  : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300'
              }`}>
                {keyloggers.length} Flagged
              </span>
            </div>

            <div className="space-y-3 flex-1 overflow-y-auto max-h-[520px]">
              {keyloggers.length === 0 ? (
                <div className="py-8 px-4 text-center font-mono space-y-4">
                  <div className="w-12 h-12 mx-auto rounded-2xl bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 flex items-center justify-center text-amber-600 dark:text-amber-400 shadow-2xs">
                    <Keyboard className="w-6 h-6" />
                  </div>
                  <div>
                    <div className="text-xs font-bold text-slate-800 dark:text-slate-200">
                      User-Mode Hook Enumeration Unavailable
                    </div>
                    <div className="text-[11px] text-slate-400 mt-1">
                      {capabilities?.keyloggerDetection ||
                        'Windows does not expose other processes\' WH_KEYBOARD_LL hooks or Raw Input sinks to user-mode APIs. Kernel telemetry is required for universal keylogger detection.'}
                    </div>
                  </div>

                  {/* Sensor Status Telemetry Grid */}
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-2 text-[10px] text-left">
                    <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200/80 dark:border-slate-800 space-y-1">
                      <div className="text-slate-400">WH_KEYBOARD:</div>
                      <div className="font-bold text-amber-600 dark:text-amber-400 flex items-center gap-1">
                        <Lock className="w-3 h-3" />
                        KERNEL ONLY
                      </div>
                    </div>
                    <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200/80 dark:border-slate-800 space-y-1">
                      <div className="text-slate-400">INPUTSINK:</div>
                      <div className="font-bold text-amber-600 dark:text-amber-400 flex items-center gap-1">
                        <Lock className="w-3 h-3" />
                        SELF-PROC ONLY
                      </div>
                    </div>
                    <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200/80 dark:border-slate-800 space-y-1">
                      <div className="text-slate-400">STATUS:</div>
                      <div className="font-bold text-slate-600 dark:text-slate-400 flex items-center gap-1">
                        <Activity className="w-3 h-3" />
                        LIMITATION
                      </div>
                    </div>
                  </div>
                </div>
              ) : (
                keyloggers.map((item, idx) => (
                  <div
                    key={idx}
                    className="p-3.5 rounded-xl bg-rose-50/70 dark:bg-rose-950/20 border border-rose-200 dark:border-rose-900/40 font-mono text-xs space-y-2"
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center space-x-2">
                        <Cpu className="w-3.5 h-3.5 text-rose-500" />
                        <span className="font-bold text-rose-700 dark:text-rose-400">{item.processName}</span>
                        <span className="text-slate-500 dark:text-slate-400 text-[10px]">(PID: {item.pid})</span>
                      </div>
                      <span className="px-2 py-0.5 rounded bg-rose-100 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 text-[9px] font-bold border border-rose-200 dark:border-rose-500/30">
                        {item.threatType}
                      </span>
                    </div>

                    <div className="text-[11px] text-slate-700 dark:text-slate-300 break-all">{item.details}</div>
                    <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate" title={item.executablePath}>
                      {item.executablePath}
                    </div>

                    <div className="flex items-center justify-end space-x-2 pt-1 border-t border-rose-200/60 dark:border-slate-800/80">
                      <button
                        onClick={() => handleKill(item.pid, item.processName)}
                        disabled={actionLoadingPid === item.pid}
                        className="flex items-center space-x-1 px-3 py-1 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-[10px] font-bold transition shadow-xs disabled:opacity-50"
                      >
                        <Skull className="w-3 h-3" />
                        <span>Terminate Process</span>
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {/* Panel 2: Live Screen Capture & RAT Monitor */}
        {(activeFilter === 'all' || activeFilter === 'screen') && (
          <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl p-4 shadow-xs dark:shadow-xl flex flex-col transition-colors duration-200">
            <div className="flex items-center justify-between mb-3 pb-2 border-b border-slate-100 dark:border-slate-800">
              <div className="flex items-center space-x-2">
                <Monitor className="w-4 h-4 text-amber-600 dark:text-amber-400" />
                <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-900 dark:text-slate-100">
                  Screen Duplication & RAT Monitor
                </h3>
              </div>
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded-md font-bold ${
                screenCaptures.length > 0
                  ? 'bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400 border border-amber-300 dark:border-amber-500/30'
                  : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300'
              }`}>
                {screenCaptures.length} Flagged
              </span>
            </div>

            <div className="space-y-3 flex-1 overflow-y-auto max-h-[520px]">
              {screenCaptures.length === 0 ? (
                <div className="py-8 px-4 text-center font-mono space-y-4">
                  <div className="w-12 h-12 mx-auto rounded-2xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 flex items-center justify-center text-emerald-600 dark:text-emerald-400 shadow-2xs">
                    <ShieldCheck className="w-6 h-6" />
                  </div>
                  <div>
                    <div className="text-xs font-bold text-slate-800 dark:text-slate-200">
                      No Known Remote-Admin Tools or Temp Executables Flagged
                    </div>
                    <div className="text-[11px] text-slate-400 mt-1">
                      {capabilities?.screenCaptureDetection ||
                        'Scans for known remote-admin tools and binaries running from Temp/Public directories. Direct DXGI/BitBlt screen-capture API calls are not intercepted in user-mode.'}
                    </div>
                  </div>

                  {/* Sensor Status Telemetry Grid */}
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-2 text-[10px] text-left">
                    <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200/80 dark:border-slate-800 space-y-1">
                      <div className="text-slate-400">DXGI / BITBLT:</div>
                      <div className="font-bold text-amber-600 dark:text-amber-400 flex items-center gap-1">
                        <Lock className="w-3 h-3" />
                        NOT INTERCEPTED
                      </div>
                    </div>
                    <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200/80 dark:border-slate-800 space-y-1">
                      <div className="text-slate-400">REMOTE TOOLS:</div>
                      <div className="font-bold text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3" />
                        0 FLAGGED
                      </div>
                    </div>
                    <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200/80 dark:border-slate-800 space-y-1">
                      <div className="text-slate-400">TEMP PATHS:</div>
                      <div className="font-bold text-cyan-600 dark:text-cyan-400 flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3" />
                        MONITORED
                      </div>
                    </div>
                  </div>
                </div>
              ) : (
                screenCaptures.map((item, idx) => (
                  <div
                    key={idx}
                    className="p-3.5 rounded-xl bg-amber-50/70 dark:bg-amber-950/20 border border-amber-200 dark:border-amber-900/40 font-mono text-xs space-y-2"
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center space-x-2">
                        <Cpu className="w-3.5 h-3.5 text-amber-500" />
                        <span className="font-bold text-amber-700 dark:text-amber-400">{item.processName}</span>
                        <span className="text-slate-500 dark:text-slate-400 text-[10px]">(PID: {item.pid})</span>
                      </div>
                      <span className="px-2 py-0.5 rounded bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400 text-[9px] font-bold border border-amber-200 dark:border-amber-500/30">
                        {item.threatType}
                      </span>
                    </div>

                    <div className="text-[11px] text-slate-700 dark:text-slate-300 break-all">{item.details}</div>
                    <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate" title={item.executablePath}>
                      {item.executablePath}
                    </div>

                    <div className="flex items-center justify-end space-x-2 pt-1 border-t border-amber-200/60 dark:border-slate-800/80">
                      <button
                        onClick={() => handleKill(item.pid, item.processName)}
                        disabled={actionLoadingPid === item.pid}
                        className="flex items-center space-x-1 px-3 py-1 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-[10px] font-bold transition shadow-xs disabled:opacity-50"
                      >
                        <Skull className="w-3 h-3" />
                        <span>Terminate Process</span>
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {/* Panel 3: In-Memory & Fileless Injection Monitor */}
        {(activeFilter === 'all' || activeFilter === 'memory') && (
          <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl p-4 shadow-xs dark:shadow-xl flex flex-col transition-colors duration-200">
            <div className="flex items-center justify-between mb-3 pb-2 border-b border-slate-100 dark:border-slate-800">
              <div className="flex items-center space-x-2">
                <Binary className="w-4 h-4 text-purple-600 dark:text-purple-400" />
                <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-900 dark:text-slate-100">
                  Virtual Memory & Injection
                </h3>
              </div>
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded-md font-bold ${
                memoryThreats.length > 0
                  ? 'bg-rose-100 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/30'
                  : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300'
              }`}>
                {memoryThreats.length} Flagged
              </span>
            </div>

            <div className="space-y-3 flex-1 overflow-y-auto max-h-[520px]">
              {memoryThreats.length === 0 ? (
                <div className="py-8 px-4 text-center font-mono space-y-4">
                  <div className="w-12 h-12 mx-auto rounded-2xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 flex items-center justify-center text-emerald-600 dark:text-emerald-400 shadow-2xs">
                    <ShieldCheck className="w-6 h-6" />
                  </div>
                  <div>
                    <div className="text-xs font-bold text-slate-800 dark:text-slate-200">
                      Virtual Address Space Clean
                    </div>
                    <div className="text-[11px] text-slate-400 mt-1">
                      {capabilities?.memoryScanner ||
                        'Scans full x64 user-mode VA space for unbacked RWX, mapped PE headers (MZ+PE), and modified-image RWX regions. Never auto-terminates without operator confirmation.'}
                    </div>
                  </div>

                  {/* Sensor Status Telemetry Grid */}
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-2 text-[10px] text-left">
                    <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200/80 dark:border-slate-800 space-y-1">
                      <div className="text-slate-400">DEP W^X:</div>
                      <div className="font-bold text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3" />
                        0 RWX VIOLATIONS
                      </div>
                    </div>
                    <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200/80 dark:border-slate-800 space-y-1">
                      <div className="text-slate-400">PE HOLLOWING:</div>
                      <div className="font-bold text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3" />
                        0 HOLLOWED MZ
                      </div>
                    </div>
                    <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200/80 dark:border-slate-800 space-y-1">
                      <div className="text-slate-400">SEDEBUG:</div>
                      <div className="font-bold text-purple-600 dark:text-purple-400 flex items-center gap-1">
                        <Layers className="w-3 h-3" />
                        ACTIVE
                      </div>
                    </div>
                  </div>
                </div>
              ) : (
                memoryThreats.map((item, idx) => (
                  <div
                    key={idx}
                    className="p-3.5 rounded-xl bg-rose-50/70 dark:bg-rose-950/20 border border-rose-200 dark:border-rose-900/40 font-mono text-xs space-y-2"
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center space-x-2">
                        <Binary className="w-3.5 h-3.5 text-purple-500" />
                        <span className="font-bold text-rose-700 dark:text-rose-400">{item.processName}</span>
                        <span className="text-slate-500 dark:text-slate-400 text-[10px]">(PID: {item.pid})</span>
                      </div>
                      <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${
                        item.severity === 'Critical'
                          ? 'bg-rose-100 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border-rose-300 dark:border-rose-500/30'
                          : 'bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400 border-amber-300 dark:border-amber-500/30'
                      }`}>
                        {item.threatType}
                      </span>
                    </div>

                    <div className="grid grid-cols-2 gap-2 text-[10px] bg-slate-100 dark:bg-slate-950 p-2 rounded-lg border border-slate-200 dark:border-slate-800">
                      <div><span className="text-slate-400">Base:</span> <span className="font-semibold text-slate-800 dark:text-slate-200">{item.baseAddress}</span></div>
                      <div><span className="text-slate-400">Size:</span> <span className="font-semibold text-slate-800 dark:text-slate-200">{(item.regionSizeBytes / 1024).toFixed(0)} KB</span></div>
                      <div><span className="text-slate-400">Protection:</span> <span className="font-semibold text-rose-600 dark:text-rose-400">{item.protection}</span></div>
                      <div><span className="text-slate-400">Severity:</span> <span className="font-semibold text-rose-600 dark:text-rose-400">{item.severity}</span></div>
                    </div>

                    <div className="text-[11px] text-slate-700 dark:text-slate-300 break-all">{item.details}</div>
                    <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate" title={item.executablePath}>
                      {item.executablePath}
                    </div>

                    <div className="flex items-center justify-end space-x-2 pt-1 border-t border-rose-200/60 dark:border-slate-800/80">
                      <button
                        onClick={() => handleKill(item.pid, item.processName)}
                        disabled={actionLoadingPid === item.pid}
                        className="flex items-center space-x-1 px-3 py-1 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-[10px] font-bold transition shadow-xs disabled:opacity-50"
                      >
                        <Skull className="w-3 h-3" />
                        <span>Terminate Process</span>
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
