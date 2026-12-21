import React from 'react';
import { createPortal } from 'react-dom';
import { AlertTriangle, ShieldCheck, Skull, Video, KeyRound, Monitor, X } from 'lucide-react';
import type { InteractiveThreatPayload, ThreatNeutralizedPayload } from '../../types';

interface ThreatWarningModalProps {
  interactiveThreat: InteractiveThreatPayload | null;
  onDecision: (action: 'KILL' | 'RESUME' | 'WHITELIST') => void;
  neutralizedThreats: ThreatNeutralizedPayload[];
  onDismissNeutralized: (index: number) => void;
}

export const ThreatWarningModal: React.FC<ThreatWarningModalProps> = ({
  interactiveThreat,
  onDecision,
  neutralizedThreats,
  onDismissNeutralized,
}) => {
  return createPortal(
    <>
      {/* 1. TOP TOAST NOTIFICATIONS FOR AUTO-KILLED THREATS (Ransomware / LOLBins) */}
      <div className="fixed top-5 right-5 z-[110] flex flex-col space-y-3 max-w-md w-full pointer-events-none">
        {neutralizedThreats.map((threat, idx) => (
          <div
            key={idx}
            className="pointer-events-auto bg-[#160b21] border-2 border-emerald-500/80 text-white rounded-xl shadow-2xl p-4 transition-all duration-300 flex items-start space-x-3"
          >
            <div className="p-2.5 bg-emerald-500/20 text-emerald-400 rounded-lg flex-shrink-0 mt-0.5">
              <ShieldCheck className="w-6 h-6 animate-pulse" />
            </div>
            <div className="flex-1 min-w-0">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold uppercase tracking-wider text-emerald-400">
                  🛡️ Autonomous Shield Active
                </span>
                <button
                  onClick={() => onDismissNeutralized(idx)}
                  className="text-slate-400 hover:text-white transition-colors p-1"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <h4 className="text-sm font-semibold text-white mt-0.5">
                Threat Neutralized: <span className="text-rose-400">{threat.processName}</span> (PID: {threat.pid})
              </h4>
              <p className="text-xs text-slate-300 mt-1 leading-relaxed">
                {threat.reason}
              </p>
              <div className="mt-2 flex items-center space-x-2 text-[11px] text-emerald-300/90 font-mono">
                <span className="bg-emerald-950/80 px-2 py-0.5 rounded border border-emerald-600/40">
                  Status: {threat.action}
                </span>
                <span className="text-slate-400">Zero files harmed</span>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* 2. INTERACTIVE MODAL FOR SENSITIVE HARDWARE / KEYLOGGER / SCREEN INTERCEPTION */}
      {interactiveThreat && (
        <div className="fixed inset-0 z-[105] flex items-center justify-center p-4 bg-slate-950/75">
          <div className="bg-[#160b21] border-2 border-pink-500/70 rounded-2xl shadow-2xl max-w-lg w-full max-h-[90vh] overflow-hidden text-white flex flex-col">
            
            {/* Modal Header */}
            <div className="bg-gradient-to-r from-rose-950/90 via-slate-900 to-rose-950/90 px-6 py-4 border-b border-rose-500/40 flex items-center justify-between">
              <div className="flex items-center space-x-3">
                <div className="p-2.5 bg-rose-500/20 text-rose-400 rounded-xl border border-rose-500/40 animate-pulse">
                  {interactiveThreat.threatType.includes('KEYLOGGER') ? (
                    <KeyRound className="w-6 h-6" />
                  ) : interactiveThreat.threatType.includes('SCREEN') ? (
                    <Monitor className="w-6 h-6" />
                  ) : (
                    <Video className="w-6 h-6" />
                  )}
                </div>
                <div>
                  <h3 className="text-base font-bold text-rose-300 tracking-wide">
                    ⚠️ SUSPICIOUS ACCESS INTERCEPTED
                  </h3>
                  <p className="text-xs text-rose-400/80 font-mono">
                    Process has been temporarily FROZEN (NtSuspendProcess)
                  </p>
                </div>
              </div>
            </div>

            {/* Modal Content */}
            <div className="p-6 space-y-4">
              <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-2.5">
                <div className="flex justify-between items-center text-xs">
                  <span className="text-slate-400">Process Name:</span>
                  <span className="font-mono font-bold text-white bg-slate-800 px-2.5 py-0.5 rounded text-sm">
                    {interactiveThreat.processName}
                  </span>
                </div>
                <div className="flex justify-between items-center text-xs">
                  <span className="text-slate-400">Process ID (PID):</span>
                  <span className="font-mono text-amber-400">{interactiveThreat.pid}</span>
                </div>
                <div className="flex justify-between items-center text-xs">
                  <span className="text-slate-400">Threat Classification:</span>
                  <span className="font-mono font-semibold text-rose-400 bg-rose-950/60 px-2 py-0.5 rounded border border-rose-800/40">
                    {interactiveThreat.threatType}
                  </span>
                </div>
                {interactiveThreat.executablePath && (
                  <div className="text-xs pt-1 border-t border-slate-800/60">
                    <span className="text-slate-400 block mb-1">Target Binary Path:</span>
                    <span className="font-mono text-slate-300 text-[11px] break-all bg-slate-900/90 p-1.5 rounded block">
                      {interactiveThreat.executablePath}
                    </span>
                  </div>
                )}
              </div>

              <div className="p-3 bg-amber-950/30 border border-amber-600/30 rounded-xl text-xs text-amber-200/90 leading-relaxed flex items-start space-x-2.5">
                <AlertTriangle className="w-4 h-4 text-amber-400 flex-shrink-0 mt-0.5" />
                <div>
                  <strong>Behavioral Details:</strong> {interactiveThreat.details}
                  <div className="mt-1 text-slate-300">
                    If this is your streaming/game software (e.g. OBS, Discord), click <strong>Trust & Whitelist</strong>. If unrecognized, click <strong>Block & Terminate</strong> immediately.
                  </div>
                </div>
              </div>
            </div>

            {/* Action Buttons */}
            <div className="bg-slate-950/80 px-6 py-4 border-t border-slate-800 flex flex-col sm:flex-row items-center justify-end space-y-2 sm:space-y-0 sm:space-x-3">
              <button
                onClick={() => onDecision('KILL')}
                className="w-full sm:w-auto px-4 py-2.5 bg-rose-600 hover:bg-rose-500 active:bg-rose-700 text-white font-semibold rounded-xl text-xs flex items-center justify-center space-x-1.5 shadow-lg shadow-rose-900/40 transition-all cursor-pointer"
              >
                <Skull className="w-4 h-4" />
                <span>🛑 Block & Terminate</span>
              </button>

              <button
                onClick={() => onDecision('RESUME')}
                className="w-full sm:w-auto px-4 py-2.5 bg-slate-800 hover:bg-slate-700 active:bg-slate-800 text-slate-200 font-medium rounded-xl text-xs transition-all cursor-pointer"
              >
                <span>⏳ Allow Once</span>
              </button>

              <button
                onClick={() => onDecision('WHITELIST')}
                className="w-full sm:w-auto px-4 py-2.5 bg-emerald-600 hover:bg-emerald-500 active:bg-emerald-700 text-white font-semibold rounded-xl text-xs flex items-center justify-center space-x-1.5 shadow-lg shadow-emerald-900/30 transition-all cursor-pointer"
              >
                <ShieldCheck className="w-4 h-4" />
                <span>✅ Trust & Whitelist</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </>,
    document.body
  );
};
