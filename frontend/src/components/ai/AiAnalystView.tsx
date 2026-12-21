import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Sparkles,
  ShieldCheck,
  RefreshCw,
  Send,
  FileText,
  Download,
  Clock,
  Cpu,
  MessageSquare,
  ListChecks,
  HelpCircle
} from 'lucide-react';
import { api } from '../../services/api';
import {
  AI_STATUS_POLL_INTERVAL_MS,
  createAiStatusPoller,
  deriveAiAvailabilityState
} from './aiStatusPoller';
import type {
  AiStatusResponse,
  AiInvestigationTargetsResponse,
  AiAnalysisResponse,
  AiSecurityReportResponse,
  AiChatResponse
} from '../../types';

interface ChatLogEntry {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  response?: AiChatResponse;
  timestamp: string;
}

export const AiAnalystView: React.FC = () => {
  const [status, setStatus] = useState<AiStatusResponse | null>(null);
  const [targets, setTargets] = useState<AiInvestigationTargetsResponse>({ incidents: [], recentEvents: [] });
  const [selectedKind, setSelectedKind] = useState<'INCIDENT' | 'SECURITY_EVENT'>('INCIDENT');
  const [selectedId, setSelectedId] = useState<string>('');

  const [analysis, setAnalysis] = useState<AiAnalysisResponse | null>(null);
  const [report, setReport] = useState<AiSecurityReportResponse | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [isGeneratingReport, setIsGeneratingReport] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);

  const [chatInput, setChatInput] = useState('');
  const [chatLog, setChatLog] = useState<ChatLogEntry[]>([]);
  const [isSendingChat, setIsSendingChat] = useState(false);

  const mountedRef = useRef(true);
  const manualRefreshInFlightRef = useRef(false);
  const selectedIdRef = useRef(selectedId);
  selectedIdRef.current = selectedId;

  const loadTargetsOnly = useCallback(async (signal?: AbortSignal) => {
    try {
      const tg = await api.getAiTargets(signal);
      if (!mountedRef.current || signal?.aborted) return;
      setTargets(tg);
      if (!selectedIdRef.current) {
        if (tg.incidents.length > 0) {
          setSelectedKind('INCIDENT');
          setSelectedId(tg.incidents[0].id);
        } else if (tg.recentEvents.length > 0) {
          setSelectedKind('SECURITY_EVENT');
          setSelectedId(tg.recentEvents[0].id);
        }
      }
    } catch {
      // Ignore abort or transient target fetch errors without clobbering UI state
    }
  }, []);

  const pollerRef = useRef<ReturnType<typeof createAiStatusPoller> | null>(null);

  const handleManualRefresh = useCallback(async () => {
    if (manualRefreshInFlightRef.current) return;
    manualRefreshInFlightRef.current = true;
    setIsRefreshing(true);
    try {
      await Promise.allSettled([
        pollerRef.current ? pollerRef.current.refreshNow() : api.getAiStatus().then((st) => { if (mountedRef.current) setStatus(st); }),
        loadTargetsOnly()
      ]);
    } finally {
      manualRefreshInFlightRef.current = false;
      if (mountedRef.current) setIsRefreshing(false);
    }
  }, [loadTargetsOnly]);

  useEffect(() => {
    mountedRef.current = true;
    const targetsAbort = new AbortController();

    const poller = createAiStatusPoller({
      fetchStatus: (signal) => api.getAiStatus(signal),
      onStatus: (nextStatus) => {
        if (mountedRef.current) setStatus(nextStatus);
      },
      intervalMs: AI_STATUS_POLL_INTERVAL_MS
    });
    pollerRef.current = poller;

    // Initial mount refresh: status + targets once; subsequent 30s & visibilitychange polls refresh status ONLY
    setIsRefreshing(true);
    void Promise.allSettled([poller.refreshNow(), loadTargetsOnly(targetsAbort.signal)]).finally(() => {
      if (mountedRef.current) setIsRefreshing(false);
    });

    return () => {
      mountedRef.current = false;
      targetsAbort.abort();
      poller.dispose();
      pollerRef.current = null;
    };
  }, [loadTargetsOnly]);

  const buildTargetReq = () =>
    selectedKind === 'INCIDENT'
      ? { incidentId: selectedId || undefined, includeLiveContext: true }
      : { eventId: selectedId || undefined, includeLiveContext: true };

  const handleAnalyze = async () => {
    if (!selectedId) return;
    try {
      setIsAnalyzing(true);
      setReport(null);
      const res = await api.analyzeWithAi(buildTargetReq());
      setAnalysis(res);
    } catch (err: any) {
      alert(err?.response?.data?.message || err?.message || 'Failed to run AI analysis.');
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleGenerateReport = async () => {
    if (!selectedId) return;
    try {
      setIsGeneratingReport(true);
      const res = await api.generateAiReport(buildTargetReq());
      setReport(res);
      setAnalysis(res.analysis);
    } catch (err: any) {
      alert(err?.response?.data?.message || err?.message || 'Failed to generate evidence report.');
    } finally {
      setIsGeneratingReport(false);
    }
  };

  const handleDownloadMarkdown = () => {
    if (!report?.markdownReport) return;
    const blob = new Blob([report.markdownReport], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${report.reportId}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleSendChat = async (e?: React.FormEvent) => {
    e?.preventDefault();
    const q = chatInput.trim();
    if (!q || isSendingChat) return;

    const userEntry: ChatLogEntry = {
      id: Math.random().toString(),
      role: 'user',
      text: q,
      timestamp: new Date().toLocaleTimeString()
    };
    setChatLog((prev) => [...prev, userEntry]);
    setChatInput('');

    try {
      setIsSendingChat(true);
      const history = chatLog.slice(-6).map((c) => ({ role: c.role, content: c.text }));
      const res = await api.chatWithAi({
        question: q,
        incidentId: selectedKind === 'INCIDENT' && selectedId ? selectedId : undefined,
        eventId: selectedKind === 'SECURITY_EVENT' && selectedId ? selectedId : undefined,
        history
      });
      setChatLog((prev) => [
        ...prev,
        {
          id: Math.random().toString(),
          role: 'assistant',
          text: res.answer,
          response: res,
          timestamp: new Date().toLocaleTimeString()
        }
      ]);
    } catch (err: any) {
      setChatLog((prev) => [
        ...prev,
        {
          id: Math.random().toString(),
          role: 'assistant',
          text: err?.response?.data?.message || 'Unable to reach AI Security Analyst endpoint.',
          timestamp: new Date().toLocaleTimeString()
        }
      ]);
    } finally {
      setIsSendingChat(false);
    }
  };

  const availability = deriveAiAvailabilityState(status);
  const isReady = availability.isReady;
  const activeTargetList = selectedKind === 'INCIDENT' ? targets.incidents : targets.recentEvents;

  return (
    <div className="space-y-4 pb-8">
      {/* Target Selection & Actions Toolbar */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl p-4 shadow-xs flex flex-wrap items-center justify-between gap-3 font-mono text-xs">
        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[260px]">
          <div className="flex items-center space-x-1 bg-slate-100 dark:bg-slate-800/80 p-1 rounded-xl">
            <button
              onClick={() => {
                setSelectedKind('INCIDENT');
                setSelectedId(targets.incidents[0]?.id || '');
              }}
              className={`px-2.5 py-1 rounded-lg text-[11px] font-bold transition ${
                selectedKind === 'INCIDENT'
                  ? 'bg-white dark:bg-slate-900 text-rose-600 dark:text-rose-400 shadow-2xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Vault Incidents ({targets.incidents.length})
            </button>
            <button
              onClick={() => {
                setSelectedKind('SECURITY_EVENT');
                setSelectedId(targets.recentEvents[0]?.id || '');
              }}
              className={`px-2.5 py-1 rounded-lg text-[11px] font-bold transition ${
                selectedKind === 'SECURITY_EVENT'
                  ? 'bg-white dark:bg-slate-900 text-rose-600 dark:text-rose-400 shadow-2xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Security Events ({targets.recentEvents.length})
            </button>
          </div>

          <select
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="flex-1 min-w-[240px] px-3 py-1.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200 text-xs focus:outline-none focus:border-rose-500/50"
          >
            {activeTargetList.length === 0 ? (
              <option value="">No recorded targets yet — run a test scenario or wait for telemetry</option>
            ) : (
              activeTargetList.map((t) => (
                <option key={t.id} value={t.id}>
                  [{t.severity}] {t.title} — {t.id.substring(0, 12)} ({new Date(t.timestampUtc).toLocaleTimeString()})
                </option>
              ))
            )}
          </select>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleAnalyze}
            disabled={!selectedId || isAnalyzing || !isReady}
            title={!isReady ? 'AI OFFLINE: Verify local Ollama and configured model availability first (never falls back to cloud).' : 'Run grounded local AI analysis'}
            className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-rose-600 hover:bg-rose-500 text-white font-bold transition disabled:opacity-50"
          >
            <Sparkles className={`w-3.5 h-3.5 ${isAnalyzing ? 'animate-spin' : ''}`} />
            <span>{isAnalyzing ? 'Analyzing...' : isReady ? 'Analyze Target' : 'AI Offline'}</span>
          </button>
          <button
            onClick={handleGenerateReport}
            disabled={!selectedId || isGeneratingReport}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-800 dark:text-slate-200 border border-slate-200 dark:border-slate-700 font-bold transition disabled:opacity-50"
          >
            <FileText className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400" />
            <span>{isGeneratingReport ? 'Building...' : 'Evidence Report'}</span>
          </button>
          {report?.markdownReport && (
            <button
              onClick={handleDownloadMarkdown}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 hover:bg-emerald-100 dark:hover:bg-emerald-500/20 text-emerald-700 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-500/30 font-bold transition"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export .md</span>
            </button>
          )}
          <button
            onClick={handleManualRefresh}
            disabled={isRefreshing}
            className="p-2 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 transition"
            title="Refresh Ollama health & evidence targets"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Main Two-Column Investigation Workspace */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        {/* Left/Center (2 cols): Grounded Structured Analysis */}
        <div className="xl:col-span-2 space-y-4">
          {!analysis ? (
            <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl p-10 text-center font-mono space-y-3 shadow-xs">
              <div className="w-12 h-12 mx-auto rounded-2xl bg-purple-50 dark:bg-purple-500/10 border border-purple-200 dark:border-purple-500/30 flex items-center justify-center text-purple-600 dark:text-purple-400">
                <Sparkles className="w-6 h-6" />
              </div>
              <div className="text-sm font-bold text-slate-900 dark:text-slate-100">
                Select a Vault Incident or Security Event to Investigate
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-lg mx-auto">
                IFX sends only minimal, secret-redacted telemetry to your local Ollama model ({status?.configuredModel || 'qwen3:8b'}) on 127.0.0.1:11434. Every output separates Verified Facts from AI Hypotheses and never falls back to external cloud models.
              </p>
              {!isReady && status?.enabled !== false && (
                <div className="inline-block px-3 py-1.5 rounded-xl bg-amber-50 dark:bg-amber-950/30 border border-amber-300 dark:border-amber-700 text-[11px] text-amber-800 dark:text-amber-300">
                  AI OFFLINE — Deterministic EDR monitoring is unaffected. To enable local AI manually, install Ollama and run:{' '}
                  <code className="font-bold">ollama pull {status?.configuredModel || 'qwen3:8b'}</code>
                </div>
              )}
            </div>
          ) : (
            <>
              {/* Validation & Epistemic Notice Banner */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl p-3.5 font-mono text-xs space-y-2 shadow-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span
                      className={`px-2 py-0.5 rounded-md text-[10px] font-bold border ${
                        analysis.aiGenerated && analysis.validation.responseValidated
                          ? 'bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-200 dark:border-emerald-500/30'
                          : analysis.statusCode === 'EVIDENCE_VALIDATION_FAILED'
                          ? 'bg-rose-50 dark:bg-rose-500/10 text-rose-700 dark:text-rose-400 border-rose-300 dark:border-rose-500/40'
                          : 'bg-amber-50 dark:bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-300 dark:border-amber-500/30'
                      }`}
                    >
                      {analysis.statusCode}
                    </span>
                    <span className="text-slate-700 dark:text-slate-300 font-semibold">{analysis.message}</span>
                  </div>
                  <span className="text-[10px] text-slate-400">
                    {analysis.providerName} • {analysis.modelUsed} • {analysis.latencyMs}ms • {analysis.validation.contextCharsSent}/{analysis.validation.contextBudgetChars} chars
                  </span>
                </div>

                {(analysis.validation.promptInjectionDetectedInTelemetry ||
                  analysis.validation.strippedHallucinatedRefs.length > 0 ||
                  analysis.validation.secretsRedactedCount > 0 ||
                  analysis.validation.blockedUnauthorizedClaims.length > 0) && (
                  <div className="flex flex-wrap gap-2 pt-1 border-t border-slate-100 dark:border-slate-800 text-[10px]">
                    {analysis.validation.secretsRedactedCount > 0 && (
                      <span className="px-2 py-0.5 rounded bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-500/30 font-bold">
                        Secrets Redacted: {analysis.validation.secretsRedactedCount}
                      </span>
                    )}
                    {analysis.validation.promptInjectionDetectedInTelemetry && (
                      <span className="px-2 py-0.5 rounded bg-amber-50 dark:bg-amber-500/10 text-amber-700 dark:text-amber-400 border border-amber-300 dark:border-amber-500/30 font-bold">
                        Untrusted Injection Neutralized
                      </span>
                    )}
                    {analysis.validation.strippedHallucinatedRefs.length > 0 && (
                      <span className="px-2 py-0.5 rounded bg-rose-50 dark:bg-rose-500/10 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/30 font-bold">
                        EVIDENCE VALIDATION FAILED — Stripped Hallucinated Refs: {analysis.validation.strippedHallucinatedRefs.join(', ')}
                      </span>
                    )}
                    {analysis.validation.blockedUnauthorizedClaims.length > 0 && (
                      <span className="px-2 py-0.5 rounded bg-rose-50 dark:bg-rose-500/10 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/30 font-bold">
                        Unauthorized Action Claims Blocked: {analysis.validation.blockedUnauthorizedClaims.length}
                      </span>
                    )}
                  </div>
                )}
              </div>

              {/* Tier 1 & Tier 2: Deterministic Verified Facts + Detection-Engine Findings */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="bg-white dark:bg-slate-900 border border-emerald-200/80 dark:border-emerald-500/30 rounded-2xl p-4 shadow-xs space-y-2.5">
                  <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-2">
                    <h3 className="text-xs font-mono font-bold uppercase text-emerald-700 dark:text-emerald-400 flex items-center gap-1.5">
                      <ShieldCheck className="w-4 h-4" />
                      Verified Facts (Deterministic)
                    </h3>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 font-bold">
                      {analysis.verifiedFacts.length}
                    </span>
                  </div>
                  <div className="space-y-2 max-h-52 overflow-y-auto font-mono text-[11px]">
                    {analysis.verifiedFacts.map((f, idx) => (
                      <div key={idx} className="p-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200/70 dark:border-slate-800">
                        <div className="text-slate-800 dark:text-slate-200 break-words">{f.statement}</div>
                        <div className="text-[10px] text-slate-400 mt-1">
                          Ref: <span className="text-emerald-600 dark:text-emerald-400 font-bold">{f.evidenceId}</span> ({f.source})
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="bg-white dark:bg-slate-900 border border-cyan-200/80 dark:border-cyan-500/30 rounded-2xl p-4 shadow-xs space-y-2.5">
                  <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-2">
                    <h3 className="text-xs font-mono font-bold uppercase text-cyan-700 dark:text-cyan-400 flex items-center gap-1.5">
                      <Cpu className="w-4 h-4" />
                      Detection-Engine Findings
                    </h3>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-50 dark:bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 font-bold">
                      {analysis.detectionEngineFindings.length}
                    </span>
                  </div>
                  <div className="space-y-2 max-h-52 overflow-y-auto font-mono text-[11px]">
                    {analysis.detectionEngineFindings.length === 0 ? (
                      <div className="py-6 text-center text-slate-400">No high-severity deterministic rule triggers on this target.</div>
                    ) : (
                      analysis.detectionEngineFindings.map((d, idx) => (
                        <div key={idx} className="p-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200/70 dark:border-slate-800">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-bold text-slate-900 dark:text-slate-100">{d.ruleOrDetector}</span>
                            <span className="text-[9px] px-1.5 py-0.5 rounded bg-rose-100 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 font-bold">
                              {d.severity}
                            </span>
                          </div>
                          <div className="text-slate-600 dark:text-slate-300 mt-1 break-words">{d.details}</div>
                          <div className="text-[10px] text-slate-400 mt-1">Ref: {d.evidenceId}</div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>

              {/* Tier 3 & Tier 4: AI Explanation, Hypotheses & Unverified Possibilities */}
              <div className="bg-white dark:bg-slate-900 border border-purple-200/80 dark:border-purple-500/30 rounded-2xl p-4 shadow-xs space-y-3 font-mono text-xs">
                <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-2">
                  <h3 className="text-xs font-bold uppercase text-purple-700 dark:text-purple-400 flex items-center gap-1.5">
                    <Sparkles className="w-4 h-4" />
                    AI Explanation, Hypotheses &amp; Unverified Possibilities
                  </h3>
                  <span className="text-[10px] px-2 py-0.5 rounded bg-purple-50 dark:bg-purple-500/10 text-purple-700 dark:text-purple-400 border border-purple-200 dark:border-purple-500/30 font-bold">
                    AI INTERPRETATION — NOT VERIFIED FACT
                  </span>
                </div>

                {!analysis.aiGenerated ? (
                  <div className="p-3 rounded-xl bg-amber-50/70 dark:bg-amber-950/20 border border-amber-200 dark:border-amber-800 text-amber-800 dark:text-amber-300 text-[11px]">
                    AI narrative unavailable ({analysis.statusCode}). Verified Facts, Detection-Engine Findings, and the Grounded Timeline above remain fully available from IFX&apos;s deterministic engine.
                  </div>
                ) : (
                  <div className="space-y-3">
                    {analysis.aiExplanation && (
                      <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200 leading-relaxed">
                        {analysis.aiExplanation}
                      </div>
                    )}
                    {analysis.correlationNarrative && (
                      <div className="p-3 rounded-xl bg-purple-50/40 dark:bg-purple-950/20 border border-purple-200/70 dark:border-purple-800/60 text-slate-700 dark:text-slate-300 text-[11px]">
                        <span className="font-bold text-purple-700 dark:text-purple-400">Multi-Event Correlation: </span>
                        {analysis.correlationNarrative}
                      </div>
                    )}

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      <div className="space-y-1.5">
                        <div className="text-[10px] font-bold uppercase text-purple-600 dark:text-purple-400">AI-Generated Hypotheses</div>
                        {analysis.aiHypotheses.length === 0 ? (
                          <div className="text-[11px] text-slate-400">None provided.</div>
                        ) : (
                          analysis.aiHypotheses.map((h, i) => (
                            <div key={i} className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-[11px]">
                              <div className="text-slate-800 dark:text-slate-200">{h.hypothesis}</div>
                              <div className="text-[10px] text-slate-400 mt-1 flex flex-wrap gap-2">
                                <span className="font-bold text-purple-600 dark:text-purple-400">Confidence: {h.confidence}</span>
                                {h.citedEvidenceIds.length > 0 && <span>Refs: {h.citedEvidenceIds.join(', ')}</span>}
                              </div>
                            </div>
                          ))
                        )}
                      </div>

                      <div className="space-y-1.5">
                        <div className="text-[10px] font-bold uppercase text-amber-600 dark:text-amber-400 flex items-center gap-1">
                          <HelpCircle className="w-3 h-3" />
                          Unverified Possibilities
                        </div>
                        {analysis.unverifiedPossibilities.length === 0 ? (
                          <div className="text-[11px] text-slate-400">None listed.</div>
                        ) : (
                          analysis.unverifiedPossibilities.map((u, i) => (
                            <div key={i} className="p-2.5 rounded-xl bg-amber-50/50 dark:bg-amber-950/20 border border-amber-200/70 dark:border-amber-800/50 text-[11px] text-slate-700 dark:text-slate-300">
                              {u}
                            </div>
                          ))
                        )}
                      </div>
                    </div>

                    {/* MITRE ATT&CK & False-Positive Assessment */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                      <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1.5">
                        <div className="text-[10px] font-bold uppercase text-rose-600 dark:text-rose-400">MITRE ATT&amp;CK Context (AI Hypothesis)</div>
                        {analysis.mitreAnalysis.length === 0 ? (
                          <div className="text-[11px] text-slate-400">No MITRE mappings generated.</div>
                        ) : (
                          analysis.mitreAnalysis.map((m, i) => (
                            <div key={i} className="text-[11px] border-b last:border-b-0 border-slate-200/60 dark:border-slate-800 pb-1.5">
                              <span className="font-bold text-rose-700 dark:text-rose-400">{m.techniqueId}</span> —{' '}
                              <span className="font-bold text-slate-800 dark:text-slate-200">{m.techniqueName}</span>{' '}
                              <span className="text-slate-400">({m.tactic}, {m.confidence})</span>
                              <div className="text-[10px] text-slate-500 dark:text-slate-400 mt-0.5">{m.rationale}</div>
                            </div>
                          ))
                        )}
                      </div>

                      <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1.5">
                        <div className="text-[10px] font-bold uppercase text-cyan-600 dark:text-cyan-400">False-Positive Assessment</div>
                        {!analysis.falsePositiveAssessment ? (
                          <div className="text-[11px] text-slate-400">Not available.</div>
                        ) : (
                          <div className="text-[11px] space-y-1">
                            <div>
                              <span className="text-slate-400">Likelihood: </span>
                              <span className="font-bold text-slate-900 dark:text-slate-100">{analysis.falsePositiveAssessment.likelihood}</span>
                            </div>
                            <div className="text-slate-700 dark:text-slate-300">{analysis.falsePositiveAssessment.rationale}</div>
                            {analysis.falsePositiveAssessment.confirmingChecks.length > 0 && (
                              <div className="text-[10px] text-slate-500 dark:text-slate-400">
                                Checks: {analysis.falsePositiveAssessment.confirmingChecks.join(' • ')}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Advisory Next Steps & Grounded Timeline */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl p-4 shadow-xs space-y-2.5 font-mono text-xs">
                  <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-2">
                    <h3 className="font-bold uppercase text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                      <ListChecks className="w-4 h-4 text-rose-500" />
                      Advisory Next Steps
                    </h3>
                    <span className="text-[9px] px-1.5 py-0.5 rounded bg-rose-50 dark:bg-rose-500/10 text-rose-700 dark:text-rose-400 border border-rose-200 dark:border-rose-500/30 font-bold">
                      MANUAL ONLY
                    </span>
                  </div>
                  <div className="space-y-2 max-h-52 overflow-y-auto text-[11px]">
                    {analysis.recommendedSteps.length === 0 ? (
                      <div className="text-slate-400 py-4 text-center">No AI recommendations generated.</div>
                    ) : (
                      analysis.recommendedSteps.map((s, i) => (
                        <div key={i} className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-bold text-slate-900 dark:text-slate-100">{s.action}</span>
                            <span className="text-[9px] px-1.5 py-0.5 rounded bg-amber-100 dark:bg-amber-500/20 text-amber-800 dark:text-amber-300 font-bold shrink-0">
                              {s.priority}
                            </span>
                          </div>
                          <div className="text-[10px] text-slate-500 dark:text-slate-400 mt-1">{s.rationale}</div>
                        </div>
                      ))
                    )}
                  </div>
                </div>

                <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl p-4 shadow-xs space-y-2.5 font-mono text-xs">
                  <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-2">
                    <h3 className="font-bold uppercase text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                      <Clock className="w-4 h-4 text-cyan-500" />
                      Grounded Timeline ({analysis.timeline.length})
                    </h3>
                  </div>
                  <div className="space-y-2 max-h-52 overflow-y-auto text-[11px]">
                    {analysis.timeline.map((t, i) => (
                      <div key={i} className="p-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                        <div className="text-[10px] text-slate-400 flex items-center justify-between">
                          <span>{new Date(t.timestampUtc).toLocaleString()}</span>
                          <span className="font-bold text-emerald-600 dark:text-emerald-400">{t.evidenceId}</span>
                        </div>
                        <div className="text-slate-800 dark:text-slate-200 mt-0.5 break-words">{t.eventSummary}</div>
                        {t.aiContextNote && (
                          <div className="text-[10px] text-purple-600 dark:text-purple-400 mt-0.5">AI Note: {t.aiContextNote}</div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </>
          )}
        </div>

        {/* Right Column (1 col): Grounded Security Investigation Chat */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl p-4 shadow-xs flex flex-col h-[640px]">
          <div className="flex items-center justify-between pb-2.5 mb-3 border-b border-slate-100 dark:border-slate-800">
            <h3 className="text-xs font-mono font-bold uppercase text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
              <MessageSquare className="w-4 h-4 text-purple-500" />
              Security Investigation Chat
            </h3>
            <span className="text-[10px] font-mono text-slate-400">
              {selectedId ? `Context: ${selectedId.substring(0, 10)}` : 'No target selected'}
            </span>
          </div>

          <div className="flex-1 overflow-y-auto space-y-3 pr-1 font-mono text-xs">
            {chatLog.length === 0 ? (
              <div className="py-10 px-3 text-center text-[11px] text-slate-400 space-y-2">
                <ShieldCheck className="w-8 h-8 mx-auto text-slate-300 dark:text-slate-700" />
                <p>Ask investigation questions grounded to the selected incident or event.</p>
                <p className="text-[10px]">
                  Example: &ldquo;What verified facts suggest this could be a false positive?&rdquo; or &ldquo;Which manual checks should I run next?&rdquo;
                </p>
              </div>
            ) : (
              chatLog.map((entry) => (
                <div
                  key={entry.id}
                  className={`p-3 rounded-xl border text-[11px] space-y-1.5 ${
                    entry.role === 'user'
                      ? 'bg-rose-50/70 dark:bg-rose-500/10 border-rose-200 dark:border-rose-500/30 ml-6'
                      : entry.response?.refusedBySecurityBoundary
                      ? 'bg-amber-50/80 dark:bg-amber-950/30 border-amber-300 dark:border-amber-700 mr-4'
                      : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 mr-4'
                  }`}
                >
                  <div className="flex items-center justify-between text-[10px] text-slate-400">
                    <span className="font-bold uppercase">
                      {entry.role === 'user'
                        ? 'Operator'
                        : entry.response?.refusedBySecurityBoundary
                        ? 'Security Boundary Refusal'
                        : 'AI Analyst (Advisory)'}
                    </span>
                    <span>{entry.timestamp}</span>
                  </div>
                  <div className="text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-words">{entry.text}</div>
                  {entry.response && entry.response.verifiedCitations.length > 0 && (
                    <div className="text-[10px] text-emerald-700 dark:text-emerald-400 pt-1 border-t border-slate-200/60 dark:border-slate-800">
                      Verified Citations: {entry.response.verifiedCitations.join(', ')}
                    </div>
                  )}
                  {entry.response && entry.response.validation.strippedHallucinatedRefs.length > 0 && (
                    <div className="text-[10px] text-rose-600 dark:text-rose-400">
                      Stripped Hallucinated Refs: {entry.response.validation.strippedHallucinatedRefs.join(', ')}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>

          <form onSubmit={handleSendChat} className="pt-3 mt-3 border-t border-slate-100 dark:border-slate-800 flex items-center gap-2">
            <input
              type="text"
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              placeholder={isReady ? 'Ask about verified evidence, MITRE, or checks...' : 'AI OFFLINE — local Ollama model unavailable'}
              disabled={isSendingChat || !isReady}
              className="flex-1 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-800 dark:text-slate-200 placeholder-slate-400 focus:outline-none focus:border-rose-500/50 disabled:opacity-60"
            />
            <button
              type="submit"
              disabled={!chatInput.trim() || isSendingChat || !isReady}
              className="p-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white transition disabled:opacity-50"
              title={isReady ? 'Send investigation question' : 'AI OFFLINE'}
            >
              <Send className="w-4 h-4" />
            </button>
          </form>
        </div>
      </div>
    </div>
  );
};
