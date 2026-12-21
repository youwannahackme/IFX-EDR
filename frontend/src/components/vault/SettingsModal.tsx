import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import {
  X,
  Settings,
  Send,
  Clock,
  ShieldCheck,
  Shield,
  Play,
  Save,
  CheckCircle2,
  Trash2
} from 'lucide-react';
import { api } from '../../services/api';
import type { ProcessWhitelistItem } from '../../types';

interface SettingsModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSettingsSaved?: () => void;
}

export const SettingsModal: React.FC<SettingsModalProps> = ({
  isOpen,
  onClose,
  onSettingsSaved
}) => {
  const [webhookUrl, setWebhookUrl] = useState('');
  const [audioDuration, setAudioDuration] = useState(30);
  const [operationalMode, setOperationalMode] = useState<'DETECT_AND_ALERT' | 'MONITOR_ONLY' | 'ACTIVE_DEFENSE'>('DETECT_AND_ALERT');
  const [enableAudioCapture, setEnableAudioCapture] = useState(false);
  const [enableWebcamCapture, setEnableWebcamCapture] = useState(false);
  const [enableScreenCapture, setEnableScreenCapture] = useState(false);
  const [enableDiscordAlerts, setEnableDiscordAlerts] = useState(false);
  const [enableClipboardMonitoring, setEnableClipboardMonitoring] = useState(false);
  const [evidenceRetentionDays, setEvidenceRetentionDays] = useState(30);
  const [securityEventRetentionDays, setSecurityEventRetentionDays] = useState(30);
  const [enableAiAnalyst, setEnableAiAnalyst] = useState(true);
  const [aiEndpointUrl, setAiEndpointUrl] = useState('http://127.0.0.1:11434');
  const [aiModel, setAiModel] = useState('qwen3:8b');
  const [aiTimeoutSeconds, setAiTimeoutSeconds] = useState(30);
  const [aiMaxContextChars, setAiMaxContextChars] = useState(12000);
  const [aiMaxOutputTokens, setAiMaxOutputTokens] = useState(1024);
  const [whitelist, setWhitelist] = useState<ProcessWhitelistItem[]>([]);
  const [isSaving, setIsSaving] = useState(false);
  const [isTesting, setIsTesting] = useState(false);
  const [saveSuccess, setSaveSuccess] = useState(false);

  useEffect(() => {
    if (!isOpen) return;
    loadData();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onClose]);

  const loadData = async () => {
    try {
      const [settings, wl] = await Promise.all([
        api.getSettings(),
        api.getWhitelist()
      ]);
      setWebhookUrl(settings.discordWebhookUrl || '');
      setAudioDuration(settings.audioDurationSeconds || 30);
      setOperationalMode(settings.operationalMode || 'DETECT_AND_ALERT');
      setEnableAudioCapture(settings.enableAudioCapture ?? false);
      setEnableWebcamCapture(settings.enableWebcamCapture ?? false);
      setEnableScreenCapture(settings.enableScreenCapture ?? false);
      setEnableDiscordAlerts(settings.enableDiscordAlerts ?? false);
      setEnableClipboardMonitoring(settings.enableClipboardMonitoring ?? false);
      setEvidenceRetentionDays(settings.evidenceRetentionDays ?? 30);
      setSecurityEventRetentionDays(settings.securityEventRetentionDays ?? 30);
      setEnableAiAnalyst(settings.enableAiAnalyst ?? true);
      setAiEndpointUrl(settings.aiEndpointUrl || 'http://127.0.0.1:11434');
      setAiModel(settings.aiModel || 'qwen3:8b');
      setAiTimeoutSeconds(settings.aiTimeoutSeconds ?? 30);
      setAiMaxContextChars(settings.aiMaxContextChars ?? 12000);
      setAiMaxOutputTokens(settings.aiMaxOutputTokens ?? 1024);
      setWhitelist(wl || []);
    } catch (err) {
      console.error('Failed to load settings', err);
    }
  };

  const handleSave = async () => {
    try {
      setIsSaving(true);
      await api.saveSettings({
        discordWebhookUrl: webhookUrl,
        audioDurationSeconds: audioDuration,
        operationalMode,
        enableAudioCapture,
        enableWebcamCapture,
        enableScreenCapture,
        enableDiscordAlerts,
        enableExternalGeoIp: true,
        enableClipboardMonitoring,
        evidenceRetentionDays,
        securityEventRetentionDays,
        enableAiAnalyst,
        aiEndpointUrl,
        aiModel,
        aiTimeoutSeconds,
        aiMaxContextChars,
        aiMaxOutputTokens
      });
      setSaveSuccess(true);
      if (onSettingsSaved) onSettingsSaved();
      setTimeout(() => setSaveSuccess(false), 3000);
    } catch (err: any) {
      alert(err?.response?.data?.message || 'Failed to save settings');
    } finally {
      setIsSaving(false);
    }
  };

  const handleTestAlert = async () => {
    try {
      setIsTesting(true);
      const res = await api.triggerTestAlert();
      alert(`Test alert dispatched: ${res.message} (Discord Status: ${res.discordDelivery})`);
    } catch (err: any) {
      alert(err?.response?.data?.message || 'Failed to trigger test alert');
    } finally {
      setIsTesting(false);
    }
  };

  const handleRemoveWhitelist = async (hash: string) => {
    if (!window.confirm(`Remove SHA-256 hash ${hash.substring(0, 12)}... from whitelist?`)) return;
    try {
      await api.removeFromWhitelist(hash);
      setWhitelist((prev) => prev.filter((w) => w.sha256Hash !== hash));
      if (onSettingsSaved) onSettingsSaved();
    } catch (err: any) {
      alert(err?.response?.data?.message || 'Failed to remove whitelist hash');
    }
  };

  if (!isOpen) return null;

  return createPortal(
    <div
      onClick={onClose}
      className="fixed inset-0 z-[100] flex items-center justify-center bg-slate-950/65 p-4 select-none"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="relative max-w-2xl w-full bg-white dark:bg-[#190d26] border border-pink-200 dark:border-pink-500/35 rounded-2xl overflow-hidden shadow-2xl flex flex-col max-h-[90vh] transition-colors duration-200"
      >
        {/* Header */}
        <div className="p-4 border-b border-pink-100 dark:border-pink-500/20 flex items-center justify-between gap-3 bg-pink-50/70 dark:bg-[#13091d] shrink-0">
          <div className="flex items-center space-x-2.5 min-w-0">
            <div className="p-1.5 rounded-lg bg-white dark:bg-pink-500/15 text-pink-600 dark:text-pink-400 border border-pink-200 dark:border-pink-500/30 shrink-0">
              <Settings className="w-4 h-4" />
            </div>
            <h3 className="text-sm font-bold text-slate-900 dark:text-pink-50 truncate">IFX EDR Configuration</h3>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 text-slate-500 dark:text-pink-200/75 hover:text-pink-700 dark:hover:text-white bg-white dark:bg-[#241236] rounded-xl border border-pink-200 dark:border-pink-500/30 shadow-sm shrink-0"
            title="Close (Esc)"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 space-y-6 overflow-y-auto flex-1 font-mono text-xs">
          {/* Operational Mode Section */}
          <div className="space-y-2 pb-4 border-b border-slate-100 dark:border-slate-800">
            <label className="text-slate-900 dark:text-slate-200 font-bold flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-rose-600 dark:text-rose-400" />
              <span>EDR Operational Mode (Autonomous Response Policy)</span>
            </label>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Configures response action when high-confidence LOLBin or ransomware attacks are detected.
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <button
                type="button"
                onClick={() => setOperationalMode('DETECT_AND_ALERT')}
                className={`p-2.5 rounded-xl border text-left transition ${
                  operationalMode === 'DETECT_AND_ALERT'
                    ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border-rose-300 dark:border-rose-500/50 font-bold shadow-2xs'
                    : 'bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800'
                }`}
              >
                <div className="font-bold">Detect & Alert</div>
                <div className="text-[10px] text-slate-500">Freezes threat; requires manual kill confirmation. (Expo Default)</div>
              </button>
              <button
                type="button"
                onClick={() => setOperationalMode('MONITOR_ONLY')}
                className={`p-2.5 rounded-xl border text-left transition ${
                  operationalMode === 'MONITOR_ONLY'
                    ? 'bg-blue-50 dark:bg-cyan-500/20 text-blue-700 dark:text-cyan-400 border-blue-300 dark:border-cyan-500/50 font-bold shadow-2xs'
                    : 'bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800'
                }`}
              >
                <div className="font-bold">Monitor Only</div>
                <div className="text-[10px] text-slate-500">Audit logs & telemetry only; zero active intervention.</div>
              </button>
              <button
                type="button"
                onClick={() => setOperationalMode('ACTIVE_DEFENSE')}
                className={`p-2.5 rounded-xl border text-left transition ${
                  operationalMode === 'ACTIVE_DEFENSE'
                    ? 'bg-emerald-50 dark:bg-emerald-500/20 text-emerald-700 dark:text-emerald-400 border-emerald-300 dark:border-emerald-500/50 font-bold shadow-2xs'
                    : 'bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800'
                }`}
              >
                <div className="font-bold">Active Defense</div>
                <div className="text-[10px] text-slate-500">Autonomous suspension & auto-kill on validated threats.</div>
              </button>
            </div>
          </div>

          {/* Forensic Privacy & Sensor Consent */}
          <div className="space-y-2 pb-4 border-b border-slate-100 dark:border-slate-800">
            <label className="text-slate-900 dark:text-slate-200 font-bold flex items-center gap-2">
              <Shield className="w-4 h-4 text-purple-600 dark:text-purple-400" />
              <span>Hardware Forensics & Privacy Consent</span>
            </label>
            <div className="space-y-2 pt-1 text-[11px]">
              <label className="flex items-start space-x-2 text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableScreenCapture}
                  onChange={(e) => setEnableScreenCapture(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 dark:border-slate-700 text-rose-600 focus:ring-rose-500"
                />
                <span>
                  <span className="font-semibold">Enable Screen Snapshot Forensics (Opt-In, Encrypted at Rest)</span>
                  <span className="block text-[10px] text-slate-500 dark:text-slate-400">Purpose: Visual desktop triage snapshot on unauthorized elevated execution.</span>
                </span>
              </label>
              <label className="flex items-start space-x-2 text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableWebcamCapture}
                  onChange={(e) => setEnableWebcamCapture(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 dark:border-slate-700 text-rose-600 focus:ring-rose-500"
                />
                <span>
                  <span className="font-semibold">Enable Webcam Visual Frame Capture (Opt-In, Encrypted at Rest)</span>
                  <span className="block text-[10px] text-slate-500 dark:text-slate-400">Purpose: Physical-presence visual attribution during unauthorized elevated execution.</span>
                </span>
              </label>
              <label className="flex items-start space-x-2 text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableAudioCapture}
                  onChange={(e) => setEnableAudioCapture(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 dark:border-slate-700 text-rose-600 focus:ring-rose-500"
                />
                <span>
                  <span className="font-semibold">Enable Ambient Microphone Recording (Opt-In, Encrypted &amp; Strictly Local)</span>
                  <span className="block text-[10px] text-slate-500 dark:text-slate-400">Purpose: Strictly local ambient audio evidence during elevated execution (never transmitted externally; revocable mid-capture).</span>
                </span>
              </label>
              <label className="flex items-start space-x-2 text-slate-700 dark:text-slate-300 cursor-pointer pt-1">
                <input
                  type="checkbox"
                  checked={enableClipboardMonitoring}
                  onChange={(e) => setEnableClipboardMonitoring(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 dark:border-slate-700 text-rose-600 focus:ring-rose-500"
                />
                <span>
                  <span className="font-semibold">Enable Clipboard Secret Monitoring (Opt-In, Zero-Leak Redacted)</span>
                  <span className="block text-[10px] text-slate-500 dark:text-slate-400">Detects private keys, API tokens, and mnemonic patterns in clipboard and schedules 30s wipe without logging raw secrets.</span>
                </span>
              </label>
              <div className="flex items-center justify-between pt-2">
                <span className="text-slate-700 dark:text-slate-300 font-semibold">Vault Evidence Retention Policy (Auditable Tombstones):</span>
                <div className="flex items-center space-x-1.5">
                  {[7, 30, 90].map((days) => (
                    <button
                      key={days}
                      type="button"
                      onClick={() => setEvidenceRetentionDays(days)}
                      className={`px-2.5 py-1 rounded-lg border text-[10px] font-bold transition ${
                        evidenceRetentionDays === days
                          ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border-rose-300 dark:border-rose-500/50'
                          : 'bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800'
                      }`}
                    >
                      {days}d
                    </button>
                  ))}
                </div>
              </div>
              <div className="flex items-center justify-between pt-1">
                <span className="text-slate-700 dark:text-slate-300 font-semibold">Operational Security Events Retention (Separate from Vault):</span>
                <div className="flex items-center space-x-1.5">
                  {[7, 30, 90].map((days) => (
                    <button
                      key={days}
                      type="button"
                      onClick={() => setSecurityEventRetentionDays(days)}
                      className={`px-2.5 py-1 rounded-lg border text-[10px] font-bold transition ${
                        securityEventRetentionDays === days
                          ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border-rose-300 dark:border-rose-500/50'
                          : 'bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800'
                      }`}
                    >
                      {days}d
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {/* Local AI Security Analyst (Ollama) */}
          <div className="space-y-2 pb-4 border-b border-slate-100 dark:border-slate-800">
            <label className="text-slate-900 dark:text-slate-200 font-bold flex items-center gap-2">
              <Shield className="w-4 h-4 text-purple-600 dark:text-purple-400" />
              <span>Local AI Security Analyst (Ollama • Read-Only)</span>
            </label>
            <label className="flex items-start space-x-2 text-[11px] text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={enableAiAnalyst}
                onChange={(e) => setEnableAiAnalyst(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 dark:border-slate-700 text-rose-600 focus:ring-rose-500"
              />
              <span>
                <span className="font-semibold">Enable Local AI Analyst (Loopback Ollama Only)</span>
                <span className="block text-[10px] text-slate-500 dark:text-slate-400">
                  Strictly local loopback inference (127.0.0.1). Deterministic EDR detection works independently if disabled or Ollama is offline.
                </span>
              </span>
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
              <div>
                <div className="text-[10px] text-slate-500 mb-1">Local Ollama Model</div>
                <input
                  type="text"
                  value={aiModel}
                  onChange={(e) => setAiModel(e.target.value)}
                  placeholder="qwen3:8b"
                  className="w-full px-3 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl text-slate-800 dark:text-slate-200 text-xs"
                />
              </div>
              <div>
                <div className="text-[10px] text-slate-500 mb-1">Loopback Endpoint (127.0.0.1:11434 or [::1]:11434)</div>
                <input
                  type="text"
                  value={aiEndpointUrl}
                  onChange={(e) => setAiEndpointUrl(e.target.value)}
                  placeholder="http://127.0.0.1:11434"
                  className="w-full px-3 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl text-slate-800 dark:text-slate-200 text-xs"
                />
              </div>
              <div>
                <div className="text-[10px] text-slate-500 mb-1">Inference Timeout (5–120s)</div>
                <input
                  type="number"
                  min={5}
                  max={120}
                  value={aiTimeoutSeconds}
                  onChange={(e) => setAiTimeoutSeconds(Number(e.target.value) || 30)}
                  className="w-full px-3 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl text-slate-800 dark:text-slate-200 text-xs"
                />
              </div>
              <div>
                <div className="text-[10px] text-slate-500 mb-1">Max Sanitized Context (2000–32000 chars)</div>
                <input
                  type="number"
                  min={2000}
                  max={32000}
                  step={1000}
                  value={aiMaxContextChars}
                  onChange={(e) => setAiMaxContextChars(Number(e.target.value) || 12000)}
                  className="w-full px-3 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl text-slate-800 dark:text-slate-200 text-xs"
                />
              </div>
              <div className="sm:col-span-2">
                <div className="text-[10px] text-slate-500 mb-1">Generation Limit / Max Output Tokens (128–4096)</div>
                <input
                  type="number"
                  min={128}
                  max={4096}
                  step={128}
                  value={aiMaxOutputTokens}
                  onChange={(e) => setAiMaxOutputTokens(Number(e.target.value) || 1024)}
                  className="w-full px-3 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl text-slate-800 dark:text-slate-200 text-xs"
                />
              </div>
            </div>
          </div>

          {/* Discord Webhook Section */}
          <div className="space-y-2">
            <label className="text-slate-900 dark:text-slate-200 font-bold flex items-center gap-2">
              <Send className="w-4 h-4 text-rose-600 dark:text-rose-400" />
              <span>Discord Webhook URL (Opt-In External Alert Dispatch)</span>
            </label>
            <label className="flex items-center space-x-2 text-[11px] text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={enableDiscordAlerts}
                onChange={(e) => setEnableDiscordAlerts(e.target.checked)}
                className="rounded border-slate-300 dark:border-slate-700 text-rose-600 focus:ring-rose-500"
              />
              <span>Enable External Discord Notifications (Disabled by Default; sends alert metadata &amp; consented visual snapshots over HTTPS)</span>
            </label>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Only valid <code className="font-bold">https://discord.com/api/webhooks/...</code> URLs are accepted.
              <span className="text-rose-600 dark:text-rose-400 font-bold"> Ambient audio is NEVER sent to Discord.</span>
            </p>
            <input
              type="text"
              placeholder="https://discord.com/api/webhooks/..."
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              className="w-full px-3.5 py-2.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl text-slate-800 dark:text-slate-200 text-xs focus:outline-none focus:border-rose-500/50 shadow-2xs"
            />
          </div>

          {/* Audio Duration Section */}
          <div className="space-y-2">
            <label className="text-slate-900 dark:text-slate-200 font-bold flex items-center gap-2">
              <Clock className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
              <span>Silent Local Audio Capture Duration (WASAPI)</span>
            </label>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Saved strictly to local disk (<code className="text-rose-600 dark:text-rose-400 font-bold">C:\ProgramData\SysGuard\Vault</code>) with NTFS DACL access protection.
            </p>
            <div className="flex items-center space-x-3">
              {[15, 30, 60].map((dur) => (
                <button
                  key={dur}
                  type="button"
                  onClick={() => setAudioDuration(dur)}
                  className={`px-4 py-2 rounded-xl border text-xs font-bold transition ${
                    audioDuration === dur
                      ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border-rose-300 dark:border-rose-500/50 font-bold shadow-2xs'
                      : 'bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {dur} Seconds
                </button>
              ))}
            </div>
          </div>

          {/* Whitelisted Hashes Section */}
          <div className="space-y-2 pt-2 border-t border-slate-100 dark:border-slate-800">
            <div className="flex items-center justify-between">
              <label className="text-slate-900 dark:text-slate-200 font-bold flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                <span>Trusted Whitelisted SHA-256 Hashes</span>
              </label>
              <span className="text-[10px] text-slate-500 dark:text-slate-400 font-bold">{whitelist.length} Whitelisted</span>
            </div>

            {whitelist.length === 0 ? (
              <div className="text-[11px] text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-slate-950/60 p-3.5 rounded-xl border border-slate-200 dark:border-slate-800">
                No custom process hashes whitelisted yet. Whitelist trusted processes from the Process Explorer table to suppress alerts.
              </div>
            ) : (
              <div className="max-h-36 overflow-y-auto space-y-1.5 bg-slate-50 dark:bg-slate-950/60 p-2.5 rounded-xl border border-slate-200 dark:border-slate-800">
                {whitelist.map((w) => (
                  <div key={w.sha256Hash} className="flex items-center justify-between py-1.5 px-2.5 hover:bg-white dark:hover:bg-slate-800/40 rounded-lg text-[11px] group">
                    <div className="flex-1 mr-2">
                      <span className="font-bold text-slate-800 dark:text-slate-200">{w.processName}</span>
                      <span className="text-slate-500 dark:text-slate-400 ml-2 text-[10px] truncate max-w-xs block sm:inline">{w.sha256Hash.substring(0, 16)}...</span>
                    </div>
                    <div className="flex items-center space-x-2 shrink-0">
                      <span className="text-[10px] text-slate-500 dark:text-slate-400">{new Date(w.addedAt).toLocaleDateString()}</span>
                      <button
                        onClick={() => handleRemoveWhitelist(w.sha256Hash)}
                        className="p-1 rounded text-slate-400 hover:text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/40 transition"
                        title="Remove from whitelist"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Footer Actions */}
        <div className="p-4 bg-pink-50/60 dark:bg-[#13091d] border-t border-pink-100 dark:border-pink-500/20 flex items-center justify-between shrink-0">
          <button
            onClick={handleTestAlert}
            disabled={isTesting}
            className="flex items-center space-x-1.5 px-3.5 py-2 rounded-xl bg-white dark:bg-[#241236] hover:bg-pink-100 dark:hover:bg-pink-500/20 text-slate-700 dark:text-pink-100 text-xs font-mono border border-pink-200 dark:border-pink-500/30 transition shadow-sm"
          >
            <Play className={`w-3.5 h-3.5 ${isTesting ? 'animate-spin' : ''}`} />
            <span>{isTesting ? 'Testing Alert...' : 'Test Alert Now'}</span>
          </button>

          <div className="flex items-center space-x-3">
            {saveSuccess && (
              <span className="text-xs text-emerald-600 dark:text-emerald-400 font-mono font-bold flex items-center gap-1">
                <CheckCircle2 className="w-3.5 h-3.5" />
                Saved!
              </span>
            )}
            <button
              onClick={handleSave}
              disabled={isSaving}
              className="flex items-center space-x-2 px-5 py-2 rounded-xl bg-gradient-to-r from-pink-600 to-fuchsia-600 hover:from-pink-500 hover:to-fuchsia-500 text-white font-bold text-xs font-mono shadow-sm transition"
            >
              <Save className="w-3.5 h-3.5" />
              <span>{isSaving ? 'Saving...' : 'Save Configuration'}</span>
            </button>
          </div>
        </div>
      </div>
    </div>,
    document.body
  );
};
