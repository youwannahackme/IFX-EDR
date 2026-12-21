import React, { useState, useEffect } from 'react';
import {
  FolderLock,
  ShieldCheck,
  ShieldAlert,
  FileCode,
  FileText,
  KeyRound,
  RefreshCw,
  AlertTriangle,
  Lock,
  Globe,
  Database,
  CheckCircle2,
  Zap,
  Info
} from 'lucide-react';
import { api } from '../../services/api';
import type { PersonalDefenseStatus } from '../../types';

export const StealerTrapsView: React.FC = () => {
  const [status, setStatus] = useState<PersonalDefenseStatus | null>(null);
  const [loading, setLoading] = useState(true);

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
    const interval = setInterval(loadStatus, 3000);
    return () => clearInterval(interval);
  }, []);

  const stealer = status?.stealerAndRansomware;
  const protectedBrowsers = stealer?.protectedBrowsers ?? [];
  const monitoredDirs = stealer?.monitoredDirectories ?? ['Desktop', 'Documents', 'Pictures', 'Downloads'];
  const totalCanaries = stealer?.totalCanariesActive ?? 0;
  const operationalMode = stealer?.operationalMode ?? 'DETECT_AND_ALERT';
  const modeLabel =
    operationalMode === 'ACTIVE_DEFENSE'
      ? 'ACTIVE DEFENSE'
      : operationalMode === 'MONITOR_ONLY'
      ? 'MONITOR ONLY'
      : 'DETECT & ALERT';

  const canaryBaitProfiles = [
    { name: 'SysGuard_Canary_Financial_2026.docx', type: 'Word Document Decoy', risk: 'High-Value Financial Trap' },
    { name: 'SysGuard_Canary_PassVault.xlsx', type: 'Excel Spreadsheet Decoy', risk: 'Password Vault Honeytoken' },
    { name: '!00_personal_crypto_keys.txt', type: 'Plaintext Cipher Decoy', risk: 'Crypto Private Key Honeypot' },
    { name: '!00_backup_tax_records.pdf', type: 'PDF Financial Decoy', risk: 'Confidential Tax Record Bait' }
  ];

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-10">
      {/* Top Banner */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 shadow-xs flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-rose-600 dark:text-rose-400" />
            Anti-InfoStealer & Ransomware Canary Fortress
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Active file system tripwires guarding browser DPAPI keys, session cookies, and personal directory honeypots
          </p>
        </div>

        <div className="flex items-center space-x-2">
          <div className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border text-xs font-mono font-bold ${
            operationalMode === 'ACTIVE_DEFENSE'
              ? 'bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-300 dark:border-emerald-500/30'
              : operationalMode === 'MONITOR_ONLY'
              ? 'bg-blue-50 dark:bg-cyan-500/10 text-blue-700 dark:text-cyan-400 border-blue-300 dark:border-cyan-500/30'
              : 'bg-amber-50 dark:bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-300 dark:border-amber-500/30'
          }`}>
            <Zap className="w-3.5 h-3.5" />
            <span>Policy: {modeLabel}</span>
          </div>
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
        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-bold text-slate-700 dark:text-slate-300 flex items-center gap-2">
              <FolderLock className="w-4 h-4 text-amber-500" />
              Browser DPAPI Guard
            </span>
            <span className="text-[10px] font-semibold text-emerald-600 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-500/10 px-2 py-0.5 rounded-full border border-emerald-200 dark:border-emerald-500/20">
              LOCKED
            </span>
          </div>
          <div className="text-xs font-mono space-y-1">
            <div className="text-slate-500 dark:text-slate-400 text-[11px]">Guarded Browsers:</div>
            <div className="text-sm font-bold text-slate-900 dark:text-slate-100">
              {protectedBrowsers.length} Installed Profiles
            </div>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-bold text-slate-700 dark:text-slate-300 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-500" />
              Active Honeypots
            </span>
            <span className="text-[10px] font-semibold text-emerald-600 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-500/10 px-2 py-0.5 rounded-full border border-emerald-200 dark:border-emerald-500/20">
              ACTIVE
            </span>
          </div>
          <div className="text-xs font-mono space-y-1">
            <div className="text-slate-500 dark:text-slate-400 text-[11px]">Canaries Deployed:</div>
            <div className="text-sm font-bold text-emerald-600 dark:text-emerald-400">
              {totalCanaries} Decoy Bait Files
            </div>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-bold text-slate-700 dark:text-slate-300 flex items-center gap-2">
              <Database className="w-4 h-4 text-blue-500" />
              Monitored Folders
            </span>
            <span className="text-[10px] font-semibold text-blue-600 dark:text-cyan-400 bg-blue-50 dark:bg-blue-500/10 px-2 py-0.5 rounded-full border border-blue-200 dark:border-blue-500/20">
              COVERED
            </span>
          </div>
          <div className="text-xs font-mono space-y-1">
            <div className="text-slate-500 dark:text-slate-400 text-[11px]">Protected Directories:</div>
            <div className="text-sm font-bold text-slate-900 dark:text-slate-100">
              {monitoredDirs.length} User Directories
            </div>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-bold text-slate-700 dark:text-slate-300 flex items-center gap-2">
              <Lock className="w-4 h-4 text-purple-500" />
              Response Mode
            </span>
            <span className="text-[10px] font-semibold text-purple-600 dark:text-purple-400 bg-purple-50 dark:bg-purple-500/10 px-2 py-0.5 rounded-full border border-purple-200 dark:border-purple-500/20">
              {modeLabel}
            </span>
          </div>
          <div className="text-xs font-mono space-y-1">
            <div className="text-slate-500 dark:text-slate-400 text-[11px]">Mitigation Protocol:</div>
            <div className="text-sm font-bold text-purple-600 dark:text-purple-400">
              Mode-Aware + RmGetList
            </div>
          </div>
        </div>
      </div>

      {/* Section 1: Browser Credential Repositories Under Watch */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 shadow-xs">
        <div className="flex items-center justify-between mb-4 border-b border-slate-100 dark:border-slate-800 pb-3">
          <div>
            <h3 className="text-xs font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <FolderLock className="w-4 h-4 text-amber-500" />
              Guarded Browser Credential Repositories & DPAPI Master Keys
            </h3>
            <p className="text-[11px] text-slate-400 dark:text-slate-500">
              Watches browser credential stores for writes/modifications/locks via FileSystemWatcher + Restart Manager (respects active EDR Operational Mode)
            </p>
          </div>
          <span className="text-[10px] font-mono px-2.5 py-1 rounded-md bg-emerald-50 dark:bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 font-bold border border-emerald-300 dark:border-emerald-500/30">
            {stealer?.stealerShieldActive ? 'WATCHERS: ACTIVE' : 'NO BROWSER PROFILES'}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {protectedBrowsers.map((browser, idx) => (
            <div
              key={idx}
              className="p-4 rounded-xl border border-slate-200/80 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40 flex flex-col justify-between"
            >
              <div>
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                    <Globe className="w-4 h-4 text-blue-500" />
                    {browser}
                  </span>
                  <span className="text-[9px] font-bold text-emerald-600 dark:text-emerald-400 bg-emerald-100 dark:bg-emerald-500/20 px-1.5 py-0.5 rounded">
                    SHIELDED
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 space-y-1 font-mono">
                  <div>• Login Data (Saved Passwords)</div>
                  <div>• Cookies & Session Tokens</div>
                  <div>• Local State (DPAPI Master Key)</div>
                  <div>• Web Data (Autofill & Profiles)</div>
                </div>
              </div>
              <div className="mt-4 pt-2 border-t border-slate-200/60 dark:border-slate-800 text-[10px] text-slate-400 font-mono">
                Only signed {browser} binaries whitelisted.
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Section 2: Honeypot Canary Decoy Traps Table */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 shadow-xs">
        <div className="flex items-center justify-between mb-4 border-b border-slate-100 dark:border-slate-800 pb-3">
          <div>
            <h3 className="text-xs font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-500" />
              Active Honeypot Canary Decoys Across Personal Folders
            </h3>
            <p className="text-[11px] text-slate-400 dark:text-slate-500">
              Hidden decoy files verified by SHA-256 baseline across user directories. Modification, renaming, or deletion triggers mode-aware alerting and response.
            </p>
          </div>
          <span className="text-[10px] font-mono px-2.5 py-1 rounded-md bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 font-bold border border-slate-200 dark:border-slate-700">
            {monitoredDirs.join(', ')}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {canaryBaitProfiles.map((bait, idx) => (
            <div
              key={idx}
              className="p-3.5 rounded-xl border border-slate-200/80 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 flex items-start space-x-3"
            >
              <div className="p-2 rounded-lg bg-emerald-100 dark:bg-emerald-500/20 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5">
                <FileText className="w-4 h-4" />
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-bold text-slate-900 dark:text-slate-100 truncate">
                    {bait.name}
                  </span>
                  <span className="text-[9px] font-bold text-emerald-600 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-500/10 px-1.5 py-0.5 rounded border border-emerald-300 dark:border-emerald-500/30">
                    HIDDEN DECOY
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">{bait.type}</div>
                <div className="text-[10px] text-rose-500 dark:text-rose-400 font-mono mt-1 font-semibold">
                  Trap Category: {bait.risk}
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Section 3: Engineering Spec Box */}
      <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-900/60 border border-slate-200/90 dark:border-slate-800">
        <h4 className="text-xs font-bold text-slate-800 dark:text-slate-200 flex items-center gap-1.5 mb-2">
          <Info className="w-4 h-4 text-emerald-500" />
          User-Mode Attribution Scope &amp; Limitations
        </h4>
        <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
          {stealer?.stealerLimitation ||
            'When a file modification or lock occurs on a canary or browser credential database, IFX queries Windows Restart Manager (rstrtmgr.dll!RmGetList) to identify locking processes, skips system indexers/AV, and fails closed (UNKNOWN) if attribution is ambiguous. User-mode FileSystemWatcher cannot intercept silent read-only copies that do not modify or hold file locks.'}
        </p>
      </div>
    </div>
  );
};
