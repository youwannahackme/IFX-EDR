import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import {
  X,
  Play,
  FlaskConical,
  CheckCircle2,
  AlertTriangle,
  Clock,
  Terminal,
  FileCode,
  Shield,
  Usb,
  Radio,
  FileLock2,
  RefreshCw
} from 'lucide-react';
import { api } from '../../services/api';

export interface TestCase {
  id: string;
  name: string;
  category: 'LOLBIN' | 'CANARY' | 'HONEYPOT' | 'PERIPHERAL' | 'NETWORK' | 'FORENSICS' | 'TELEMETRY';
  type: 'SIMULATION' | 'INTEGRATION_TEST';
  description: string;
  expectedResult: string;
  run: () => Promise<{ success: boolean; details: string; incidentId?: string }>;
}

interface TestRunResult {
  testId: string;
  status: 'PENDING' | 'RUNNING' | 'PASS' | 'FAIL';
  startTime: string;
  completionTime?: string;
  actualResult?: string;
  error?: string;
  incidentId?: string;
}

interface TestingLabModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const TestingLabModal: React.FC<TestingLabModalProps> = ({ isOpen, onClose }) => {
  const [results, setResults] = useState<Record<string, TestRunResult>>({});
  const [isRunningAll, setIsRunningAll] = useState(false);

  const testCases: TestCase[] = [
    {
      id: 'TC-01',
      name: 'Process Monitoring & Elevation Test',
      category: 'TELEMETRY',
      type: 'SIMULATION',
      description: 'Tests process discovery, token elevation classification, and PID lookup.',
      expectedResult: 'System returns active processes with correct PID and elevation flag.',
      run: async () => {
        const procs = await api.getProcesses();
        return {
          success: procs.length > 0,
          details: `Successfully enumerated ${procs.length} live host processes.`
        };
      }
    },
    {
      id: 'TC-02',
      name: 'Obfuscated PowerShell (-enc) Test',
      category: 'LOLBIN',
      type: 'SIMULATION',
      description: 'Simulates encoded Base64 UTF-16LE download cradle invocation.',
      expectedResult: 'Decodes Base64 UTF-16LE, matches T1059.001, broadcasts THREAT_NEUTRALIZED.',
      run: async () => {
        const res = await api.simulateLolBin('POWERSHELL');
        return {
          success: res.success,
          details: `Detected: ${res.finding?.ruleId} [${res.finding?.technique}] - Confidence: ${res.finding?.confidence}`
        };
      }
    },
    {
      id: 'TC-03',
      name: 'Certutil Payload Download Test',
      category: 'LOLBIN',
      type: 'SIMULATION',
      description: 'Simulates certutil.exe -urlcache -split -f remote payload staging.',
      expectedResult: 'Flags certutil download abuse (T1105) without payload execution.',
      run: async () => {
        const res = await api.simulateLolBin('CERTUTIL');
        return {
          success: res.success,
          details: `Detected: ${res.finding?.ruleId} [${res.finding?.technique}]`
        };
      }
    },
    {
      id: 'TC-04',
      name: 'Mshta Scriptlet Proxy Execution Test',
      category: 'LOLBIN',
      type: 'SIMULATION',
      description: 'Simulates mshta.exe with inline javascript: execution protocol.',
      expectedResult: 'Flags Signed Binary Proxy Execution: Mshta (T1218.005).',
      run: async () => {
        const res = await api.simulateLolBin('MSHTA');
        return {
          success: res.success,
          details: `Detected: ${res.finding?.ruleId} - ${res.finding?.summary}`
        };
      }
    },
    {
      id: 'TC-05',
      name: 'Rundll32 Scriptlet & DLL Proxy Test',
      category: 'LOLBIN',
      type: 'SIMULATION',
      description: 'Simulates rundll32.exe mshtml,RunHTMLApplication scriptlet trigger.',
      expectedResult: 'Flags Rundll32 proxy execution (T1218.011).',
      run: async () => {
        const res = await api.simulateLolBin('RUNDLL32');
        return {
          success: res.success,
          details: `Detected: ${res.finding?.ruleId} - ${res.finding?.summary}`
        };
      }
    },
    {
      id: 'TC-06',
      name: 'Bitsadmin Background Download Test',
      category: 'LOLBIN',
      type: 'SIMULATION',
      description: 'Simulates bitsadmin.exe /transfer background staging job.',
      expectedResult: 'Flags BITS Jobs Payload Staging (T1197).',
      run: async () => {
        const res = await api.simulateLolBin('BITSADMIN');
        return {
          success: res.success,
          details: `Detected: ${res.finding?.ruleId} - ${res.finding?.summary}`
        };
      }
    },
    {
      id: 'TC-07',
      name: 'Persistence & PE Header Verification Test',
      category: 'FORENSICS',
      type: 'INTEGRATION_TEST',
      description: 'Audits Authenticode signatures, PE architecture, and loaded process modules.',
      expectedResult: 'Returns digital signature validity, certificate details, and loaded modules.',
      run: async () => {
        const res = await api.verifyPersistenceFile('C:\\Windows\\System32\\version.dll', true);
        return {
          success: res.fileExists && res.status.includes('Verified'),
          details: `Verified ${res.path} (${res.architecture}, ${res.status}, Loaded by ${res.loadedByProcesses.length} procs)`
        };
      }
    },
    {
      id: 'TC-08',
      name: 'Ransomware Canary Tampering Test',
      category: 'CANARY',
      type: 'SIMULATION',
      description: 'Simulates tripwire on financial decoy file (!00_personal_crypto_keys.txt) via dedicated canary endpoint.',
      expectedResult: 'Emits RANSOMWARE_BLOCKED simulation event with attribution metadata and logs SecurityEventRecord.',
      run: async () => {
        const res = await api.simulateCanary();
        return {
          success: res.success,
          details: res.message || `Canary simulation dispatched (${res.canaryPath || 'decoy'}).`
        };
      }
    },
    {
      id: 'TC-09',
      name: 'Synthetic Honeypot Tripwire Test',
      category: 'HONEYPOT',
      type: 'SIMULATION',
      description: 'Simulates InfoStealer accessing %LOCALAPPDATA%\\SysGuard\\Honeypots\\wallet.dat.',
      expectedResult: 'Trips honeypot alarm, persists HONEYPOT_TRIPPED record, alerts UI.',
      run: async () => {
        const res = await api.simulateHoneypot();
        return {
          success: res.success,
          details: res.message || 'Honeypot tripwire verified.'
        };
      }
    },
    {
      id: 'TC-10',
      name: 'BadUSB Hardware Heuristic Test',
      category: 'PERIPHERAL',
      type: 'SIMULATION',
      description: 'Simulates insertion of programmable Digispark/Teensy HID injector (VID_16C0).',
      expectedResult: 'Flags SUSPICIOUS_PROGRAMMABLE_HID_KEYBOARD without disabling hardware.',
      run: async () => {
        const res = await api.simulateBadUsb();
        return {
          success: res.success,
          details: res.message || 'BadUSB heuristic alert verified.'
        };
      }
    },
    {
      id: 'TC-11',
      name: 'Network Connection & Threat Map Test',
      category: 'NETWORK',
      type: 'INTEGRATION_TEST',
      description: 'Audits active TCP/UDP sockets with owning PID and offline GeoIP mapping.',
      expectedResult: 'Maps sockets to executable paths and resolves geographical locations.',
      run: async () => {
        const conns = await api.getActiveConnections();
        return {
          success: conns.length > 0,
          details: `Audited ${conns.length} active sockets (${conns.filter(c => c.isLocal).length} local, ${conns.filter(c => !c.isLocal).length} external).`
        };
      }
    },
    {
      id: 'TC-12',
      name: 'Forensic Vault Hash-Chain Verification',
      category: 'FORENSICS',
      type: 'INTEGRATION_TEST',
      description: 'Verifies SHA-256 cryptographic hash-chain across all recorded incident artifacts.',
      expectedResult: 'Confirms evidence integrity and validates zero database tampering.',
      run: async () => {
        const chain = await api.verifyIncidentChain();
        return {
          success: chain.chainIntact,
          details: `Validated ${chain.totalIncidents} incidents in chain. Status: ${chain.status}`
        };
      }
    }
  ];

  const runTestCase = async (tc: TestCase) => {
    const startTime = new Date().toLocaleTimeString();
    setResults((prev) => ({
      ...prev,
      [tc.id]: {
        testId: tc.id,
        status: 'RUNNING',
        startTime
      }
    }));

    try {
      const outcome = await tc.run();
      setResults((prev) => ({
        ...prev,
        [tc.id]: {
          testId: tc.id,
          status: outcome.success ? 'PASS' : 'FAIL',
          startTime,
          completionTime: new Date().toLocaleTimeString(),
          actualResult: outcome.details,
          incidentId: outcome.incidentId
        }
      }));
    } catch (err: any) {
      setResults((prev) => ({
        ...prev,
        [tc.id]: {
          testId: tc.id,
          status: 'FAIL',
          startTime,
          completionTime: new Date().toLocaleTimeString(),
          actualResult: 'Execution exception',
          error: err?.message || 'Unknown test error'
        }
      }));
    }
  };

  const runAllTests = async () => {
    setIsRunningAll(true);
    for (const tc of testCases) {
      await runTestCase(tc);
      await new Promise((r) => setTimeout(r, 300));
    }
    setIsRunningAll(false);
  };

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const passedCount = Object.values(results).filter((r) => r.status === 'PASS').length;
  const failedCount = Object.values(results).filter((r) => r.status === 'FAIL').length;

  return createPortal(
    <div
      onClick={onClose}
      className="fixed inset-0 z-[100] flex items-center justify-center bg-slate-950/65 p-4 select-none"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="relative max-w-4xl w-full bg-white dark:bg-[#190d26] border border-pink-200 dark:border-pink-500/35 rounded-2xl overflow-hidden shadow-2xl flex flex-col max-h-[92vh] transition-colors duration-200"
      >
        {/* Header */}
        <div className="p-4 border-b border-pink-100 dark:border-pink-500/20 flex items-center justify-between gap-3 bg-pink-50/70 dark:bg-[#13091d] shrink-0">
          <div className="flex items-center space-x-3 min-w-0 flex-1">
            <div className="p-2 rounded-xl bg-white dark:bg-pink-500/15 text-pink-600 dark:text-pink-400 border border-pink-200 dark:border-pink-500/30 shrink-0">
              <FlaskConical className="w-5 h-5" />
            </div>
            <div className="min-w-0 flex-1">
              <h3 className="text-sm font-bold text-slate-900 dark:text-pink-50 flex items-center gap-2 min-w-0">
                <span className="truncate">Security Testing Lab &amp; Verification Suite</span>
                <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-pink-100 dark:bg-pink-500/20 text-pink-700 dark:text-pink-300 border border-pink-300 dark:border-pink-500/40 shrink-0">
                  Expo Edition
                </span>
              </h3>
              <p className="text-[11px] text-pink-900/55 dark:text-pink-200/60 font-mono truncate">
                Harmless, non-destructive simulation fixtures to verify EDR detectors and evidence integrity.
              </p>
            </div>
          </div>
          <div className="flex items-center space-x-2 shrink-0">
            <button
              onClick={runAllTests}
              disabled={isRunningAll}
              className="flex items-center space-x-1.5 px-3 py-1.5 rounded-xl bg-gradient-to-r from-pink-600 to-fuchsia-600 hover:from-pink-500 hover:to-fuchsia-500 text-white text-xs font-mono font-bold shadow-sm transition disabled:opacity-50"
            >
              <Play className={`w-3.5 h-3.5 ${isRunningAll ? 'animate-spin' : 'fill-white'}`} />
              <span>{isRunningAll ? 'Running Suite...' : 'Run All Scenarios'}</span>
            </button>
            <button
              onClick={onClose}
              className="p-1.5 text-slate-500 dark:text-pink-200/75 hover:text-pink-700 dark:hover:text-white bg-white dark:bg-[#241236] rounded-xl border border-pink-200 dark:border-pink-500/30"
              title="Close (Esc)"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Status Bar */}
        <div className="px-6 py-2.5 bg-slate-100/60 dark:bg-slate-950/40 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between text-xs font-mono shrink-0">
          <div className="flex items-center space-x-4">
            <span className="text-slate-500 dark:text-slate-400">Total Scenarios: {testCases.length}</span>
            <span className="text-emerald-600 dark:text-emerald-400 font-bold">Passed: {passedCount}</span>
            {failedCount > 0 && <span className="text-rose-600 dark:text-rose-400 font-bold">Failed: {failedCount}</span>}
          </div>
          <span className="text-[11px] text-slate-400">Safe Test Double Mode: Zero Malicious Code Executed</span>
        </div>

        {/* Test Cases Table */}
        <div className="p-6 overflow-y-auto flex-1 space-y-3 font-mono text-xs">
          {testCases.map((tc) => {
            const res = results[tc.id];
            const isRunning = res?.status === 'RUNNING';
            const isPass = res?.status === 'PASS';
            const isFail = res?.status === 'FAIL';

            return (
              <div
                key={tc.id}
                className={`p-3.5 rounded-xl border transition-all duration-200 ${
                  isPass
                    ? 'bg-emerald-50/40 dark:bg-emerald-500/5 border-emerald-300 dark:border-emerald-500/30'
                    : isFail
                    ? 'bg-rose-50/40 dark:bg-rose-500/5 border-rose-300 dark:border-rose-500/30'
                    : 'bg-white dark:bg-slate-950/60 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                }`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="space-y-1 flex-1">
                    <div className="flex items-center space-x-2">
                      <span className="font-bold text-[11px] px-1.5 py-0.5 rounded-md bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700">
                        {tc.id}
                      </span>
                      <span className="font-bold text-slate-900 dark:text-slate-100">{tc.name}</span>
                      <span className="text-[10px] px-1.5 py-0.2 rounded bg-rose-50 dark:bg-rose-500/10 text-rose-600 dark:text-rose-400 border border-rose-200 dark:border-rose-500/20">
                        {tc.type}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">{tc.description}</p>
                    <p className="text-[10px] text-slate-400 dark:text-slate-500">
                      <span className="font-bold">Expected: </span>
                      {tc.expectedResult}
                    </p>

                    {res && res.actualResult && (
                      <div className="mt-2 p-2 rounded-lg bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-[11px]">
                        <span className="font-bold text-slate-700 dark:text-slate-300">Result: </span>
                        <span className={isPass ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-600 dark:text-rose-400'}>
                          {res.actualResult}
                        </span>
                        {res.error && <p className="text-rose-500 text-[10px] mt-0.5">{res.error}</p>}
                      </div>
                    )}
                  </div>

                  {/* Actions & Status Badge */}
                  <div className="flex flex-col items-end space-y-2 shrink-0">
                    <button
                      onClick={() => runTestCase(tc)}
                      disabled={isRunning || isRunningAll}
                      className="flex items-center space-x-1 px-3 py-1 rounded-lg text-xs font-semibold bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-800 dark:text-slate-200 border border-slate-300 dark:border-slate-700 transition disabled:opacity-50"
                    >
                      {isRunning ? (
                        <>
                          <RefreshCw className="w-3 h-3 animate-spin text-rose-500" />
                          <span>Testing...</span>
                        </>
                      ) : (
                        <>
                          <Play className="w-3 h-3 text-rose-500 fill-rose-500" />
                          <span>Run Test</span>
                        </>
                      )}
                    </button>

                    {res && (
                      <div className="flex items-center space-x-1 text-[11px]">
                        {isPass && (
                          <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-bold">
                            <CheckCircle2 className="w-3.5 h-3.5" /> PASS
                          </span>
                        )}
                        {isFail && (
                          <span className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400 font-bold">
                            <AlertTriangle className="w-3.5 h-3.5" /> FAIL
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>,
    document.body
  );
};
