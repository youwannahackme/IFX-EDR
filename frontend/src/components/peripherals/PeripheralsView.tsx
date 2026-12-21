import React, { useState, useEffect } from 'react';
import {
  Video,
  Mic,
  Keyboard,
  ClipboardCheck,
  Lock,
  RefreshCw,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Usb,
  Info
} from 'lucide-react';
import { api } from '../../services/api';
import type { PersonalDefenseStatus } from '../../types';

export const PeripheralsView: React.FC = () => {
  const [status, setStatus] = useState<PersonalDefenseStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [isWiping, setIsWiping] = useState(false);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const loadStatus = async () => {
    try {
      const data = await api.getPersonalDefenseStatus();
      setStatus(data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStatus();
    const interval = setInterval(loadStatus, 2500);
    return () => clearInterval(interval);
  }, []);

  const handleWipeClipboard = async () => {
    try {
      setIsWiping(true);
      const res = await api.wipeClipboard();
      setActionNotice(res.message || 'Clipboard wiped securely.');
      setTimeout(() => setActionNotice(null), 3500);
    } catch {
      setActionNotice('Failed to wipe clipboard.');
    } finally {
      setIsWiping(false);
    }
  };

  const handleLockWorkstation = async () => {
    if (window.confirm('Trigger immediate emergency Windows workstation lock?')) {
      await api.lockWorkstation();
    }
  };

  const pSec = status?.peripheralSecurity;
  const webcamInUse = pSec?.webcamInUse ?? false;
  const micInUse = pSec?.microphoneInUse ?? false;
  const activeStreams = pSec?.activeStreams ?? [];

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-10">
      {/* Top Banner & Quick Controls */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 shadow-xs flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Usb className="w-5 h-5 text-purple-600 dark:text-purple-400" />
            Physical & Peripheral Hardware Security
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Windows ConsentStore webcam/mic monitor, USB HID device enumeration, and opt-in clipboard protection
          </p>
        </div>

        <div className="flex items-center space-x-2">
          {actionNotice && (
            <span className="text-xs font-mono font-bold text-emerald-600 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-300 dark:border-emerald-500/30 px-3 py-1.5 rounded-lg animate-fade-in">
              ✓ {actionNotice}
            </span>
          )}
          <button
            onClick={handleWipeClipboard}
            disabled={isWiping}
            className="flex items-center space-x-1.5 px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 text-xs font-mono font-semibold transition"
          >
            <ClipboardCheck className="w-4 h-4 text-blue-500" />
            <span>{isWiping ? 'Wiping...' : 'Wipe Clipboard'}</span>
          </button>
          <button
            onClick={handleLockWorkstation}
            className="flex items-center space-x-1.5 px-3.5 py-2 rounded-lg bg-rose-50 dark:bg-rose-500/10 hover:bg-rose-100 dark:hover:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/30 text-xs font-mono font-bold transition shadow-xs"
          >
            <Lock className="w-4 h-4 text-rose-600 dark:text-rose-400" />
            <span>Emergency Lock</span>
          </button>
          <button
            onClick={loadStatus}
            className="p-2 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-400 border border-slate-300 dark:border-slate-700 transition"
            title="Refresh status"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Webcam Sensor */}
        <div className={`p-4 rounded-xl border flex flex-col justify-between transition-colors ${
          webcamInUse
            ? 'bg-rose-50/80 dark:bg-rose-950/20 border-rose-300 dark:border-rose-800 text-rose-900 dark:text-rose-100'
            : 'bg-white dark:bg-slate-900 border-slate-200/90 dark:border-slate-800'
        }`}>
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-bold text-slate-700 dark:text-slate-300 flex items-center gap-2">
              <Video className="w-4 h-4 text-blue-500" />
              Webcam Sensor
            </span>
            {webcamInUse ? (
              <span className="flex items-center gap-1 text-[10px] font-bold text-rose-600 dark:text-rose-400 bg-rose-100 dark:bg-rose-500/20 px-2 py-0.5 rounded-full border border-rose-300 dark:border-rose-500/40 animate-pulse">
                <span className="w-1.5 h-1.5 rounded-full bg-rose-500 animate-ping"></span>
                LIVE STREAMING
              </span>
            ) : (
              <span className="text-[10px] font-semibold text-emerald-600 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-500/10 px-2 py-0.5 rounded-full border border-emerald-200 dark:border-emerald-500/20">
                IDLE / SECURED
              </span>
            )}
          </div>
          <div className="text-xs font-mono space-y-1">
            <div className="text-slate-500 dark:text-slate-400 text-[11px]">Hardware Access State:</div>
            <div className="text-sm font-bold text-slate-900 dark:text-slate-100">
              {webcamInUse ? 'Camera In Use' : 'No Active Video Feeds'}
            </div>
          </div>
        </div>

        {/* Microphone Sensor */}
        <div className={`p-4 rounded-xl border flex flex-col justify-between transition-colors ${
          micInUse
            ? 'bg-rose-50/80 dark:bg-rose-950/20 border-rose-300 dark:border-rose-800 text-rose-900 dark:text-rose-100'
            : 'bg-white dark:bg-slate-900 border-slate-200/90 dark:border-slate-800'
        }`}>
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-bold text-slate-700 dark:text-slate-300 flex items-center gap-2">
              <Mic className="w-4 h-4 text-emerald-500" />
              Microphone Sensor
            </span>
            {micInUse ? (
              <span className="flex items-center gap-1 text-[10px] font-bold text-rose-600 dark:text-rose-400 bg-rose-100 dark:bg-rose-500/20 px-2 py-0.5 rounded-full border border-rose-300 dark:border-rose-500/40 animate-pulse">
                <span className="w-1.5 h-1.5 rounded-full bg-rose-500 animate-ping"></span>
                RECORDING
              </span>
            ) : (
              <span className="text-[10px] font-semibold text-emerald-600 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-500/10 px-2 py-0.5 rounded-full border border-emerald-200 dark:border-emerald-500/20">
                IDLE / SECURED
              </span>
            )}
          </div>
          <div className="text-xs font-mono space-y-1">
            <div className="text-slate-500 dark:text-slate-400 text-[11px]">Audio Recording State:</div>
            <div className="text-sm font-bold text-slate-900 dark:text-slate-100">
              {micInUse ? 'Mic In Use' : 'No Active Audio Capture'}
            </div>
          </div>
        </div>

        {/* BadUSB Keyboard Shield */}
        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-bold text-slate-700 dark:text-slate-300 flex items-center gap-2">
              <Keyboard className="w-4 h-4 text-purple-500" />
              BadUSB Guard
            </span>
            <span className="text-[10px] font-semibold text-amber-700 dark:text-amber-400 bg-amber-50 dark:bg-amber-500/10 px-2 py-0.5 rounded-full border border-amber-200 dark:border-amber-500/20">
              HID ENUM ONLY
            </span>
          </div>
          <div className="text-xs font-mono space-y-1">
            <div className="text-slate-500 dark:text-slate-400 text-[11px]">Baseline HID Keyboards:</div>
            <div className="text-sm font-bold text-purple-600 dark:text-purple-400">
              {pSec?.connectedKeyboardsCount ?? 0} Enumerated Devices
            </div>
          </div>
        </div>

        {/* Clipboard Shield */}
        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-bold text-slate-700 dark:text-slate-300 flex items-center gap-2">
              <ClipboardCheck className="w-4 h-4 text-blue-500" />
              Clipboard Shield
            </span>
            {pSec?.clipboardMonitoringEnabled ? (
              <span className="text-[10px] font-semibold text-emerald-600 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-500/10 px-2 py-0.5 rounded-full border border-emerald-200 dark:border-emerald-500/20">
                OPT-IN ACTIVE
              </span>
            ) : (
              <span className="text-[10px] font-semibold text-slate-600 dark:text-slate-400 bg-slate-100 dark:bg-slate-800 px-2 py-0.5 rounded-full border border-slate-200 dark:border-slate-700">
                OPT-IN OFF
              </span>
            )}
          </div>
          <div className="text-xs font-mono space-y-1">
            <div className="text-slate-500 dark:text-slate-400 text-[11px]">Secret Leak Detector:</div>
            <div className={`text-sm font-bold ${pSec?.clipboardMonitoringEnabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-600 dark:text-slate-400'}`}>
              {pSec?.clipboardMonitoringEnabled ? 'Active (Redacted Alerts + 30s Wipe)' : 'Disabled by Default (Manual Wipe Ready)'}
            </div>
          </div>
        </div>
      </div>

      {/* Main Section: Active Hardware Privacy Consent Streams */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 shadow-xs">
        <div className="flex items-center justify-between mb-4 border-b border-slate-100 dark:border-slate-800 pb-3">
          <div>
            <h3 className="text-xs font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-500" />
              Active Hardware Privacy Consent Registry Monitor
            </h3>
            <p className="text-[11px] text-slate-400 dark:text-slate-500">
              Direct interception of Windows CapabilityAccessManager ConsentStore for cameras and microphones
            </p>
          </div>
          <span className="text-[10px] font-mono px-2.5 py-1 rounded-md bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 font-bold border border-slate-200 dark:border-slate-700">
            POLL: 2500ms
          </span>
        </div>

        {activeStreams.length === 0 ? (
          <div className="py-12 flex flex-col items-center justify-center text-center">
            <CheckCircle2 className="w-10 h-10 text-emerald-500/80 mb-2" />
            <h4 className="text-sm font-bold text-slate-800 dark:text-slate-200">No Applications Currently Accessing Hardware</h4>
            <p className="text-xs text-slate-400 dark:text-slate-500 max-w-md mt-1">
              Your webcam and microphone hardware devices are currently dormant. No desktop or packaged applications are streaming sensor data.
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            {activeStreams.map((stream, idx) => (
              <div
                key={idx}
                className="p-4 rounded-xl border border-rose-300 dark:border-rose-900/60 bg-rose-50/50 dark:bg-rose-950/20 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="flex items-start space-x-3">
                  <div className="p-2 rounded-lg bg-rose-100 dark:bg-rose-900/40 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5">
                    {stream.deviceType.toLowerCase() === 'webcam' ? <Video className="w-5 h-5 animate-pulse" /> : <Mic className="w-5 h-5 animate-pulse" />}
                  </div>
                  <div>
                    <div className="flex items-center space-x-2">
                      <span className="text-sm font-bold text-slate-900 dark:text-slate-100">
                        {stream.appName}
                      </span>
                      <span className="text-[10px] uppercase font-mono font-bold px-2 py-0.5 rounded bg-rose-200 dark:bg-rose-900/60 text-rose-800 dark:text-rose-300 border border-rose-300 dark:border-rose-700">
                        {stream.deviceType} ACTIVE
                      </span>
                    </div>
                    <div className="text-xs text-slate-500 dark:text-slate-400 font-mono mt-1 break-all">
                      {stream.executablePath}
                    </div>
                  </div>
                </div>
                <div className="text-right font-mono text-xs text-slate-400">
                  <span>Stream Started: </span>
                  <span className="text-slate-700 dark:text-slate-300 font-bold">
                    {stream.lastUsedStart ? new Date(stream.lastUsedStart).toLocaleTimeString() : 'Active'}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Info & Architectural Specs */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-900/60 border border-slate-200/90 dark:border-slate-800">
          <h4 className="text-xs font-bold text-slate-800 dark:text-slate-200 flex items-center gap-1.5 mb-2">
            <Info className="w-4 h-4 text-purple-500" />
            BadUSB / USB HID Enumeration Scope &amp; Limitation
          </h4>
          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            {pSec?.limitations?.badUsb ||
              'IFX enumerates newly attached HID keyboards via Win32 Raw Input / VID-PID heuristics and alerts without automatically locking your workstation. Live global keystroke timing capture is NOT installed (no covert keyboard hook).'}
          </p>
        </div>

        <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-900/60 border border-slate-200/90 dark:border-slate-800">
          <h4 className="text-xs font-bold text-slate-800 dark:text-slate-200 flex items-center gap-1.5 mb-2">
            <Info className="w-4 h-4 text-blue-500" />
            Clipboard Secret Monitoring (Opt-In &amp; Zero-Leak Redaction)
          </h4>
          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            {pSec?.limitations?.clipboard ||
              'Automatic clipboard monitoring is disabled by default for privacy and can be enabled in Settings. When enabled, IFX never logs or transmits raw secret substrings — alerts emit generic redacted labels only and schedule a 30-second wipe.'}
          </p>
        </div>
      </div>
    </div>
  );
};
