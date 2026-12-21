import React, { useState, useMemo, useEffect } from 'react';
import {
  Clock,
  Send,
  Maximize2,
  ShieldAlert,
  Camera,
  Monitor,
  Copy,
  Check,
  Search,
  Trash2,
  ChevronLeft,
  ChevronRight,
  Filter,
  Terminal,
  Hash,
  ShieldCheck,
  ImageOff,
  Download
} from 'lucide-react';
import type { IncidentRecord } from '../../types';
import { api, fetchAuthenticatedMediaBlobUrl } from '../../services/api';
import { AudioPlayer } from './AudioPlayer';
import { LightboxModal } from '../common/LightboxModal';

interface AuthenticatedVaultImageProps {
  src: string;
  alt: string;
  className: string;
  onError: () => void;
  onClick: (resolvedBlobUrl: string) => void;
  onResolved?: (resolvedBlobUrl: string) => void;
}

const AuthenticatedVaultImage: React.FC<AuthenticatedVaultImageProps> = ({
  src,
  alt,
  className,
  onError,
  onClick,
  onResolved
}) => {
  const [blobUrl, setBlobUrl] = useState<string>('');

  useEffect(() => {
    let cancelled = false;
    let objectUrl: string | null = null;
    const controller = new AbortController();

    fetchAuthenticatedMediaBlobUrl(src, controller.signal)
      .then((url) => {
        if (cancelled) {
          URL.revokeObjectURL(url);
          return;
        }
        objectUrl = url;
        setBlobUrl(url);
        onResolved?.(url);
      })
      .catch(() => {
        if (!cancelled) {
          onError();
        }
      });

    return () => {
      cancelled = true;
      controller.abort();
      if (objectUrl) {
        URL.revokeObjectURL(objectUrl);
      }
    };
  }, [src]);

  if (!blobUrl) {
    return <div className={className} />;
  }

  return (
    <img
      src={blobUrl}
      alt={alt}
      onError={onError}
      className={className}
      onClick={() => onClick(blobUrl)}
    />
  );
};

interface VaultViewProps {
  incidents: IncidentRecord[];
  onRefresh?: () => void;
}

export const VaultView: React.FC<VaultViewProps> = ({ incidents, onRefresh }) => {
  const [selectedImage, setSelectedImage] = useState<{
    url: string;
    title: string;
    subtitle: string;
  } | null>(null);

  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [elevationFilter, setElevationFilter] = useState<'ALL' | 'FullAdmin' | 'FilteredUser' | 'AUDIO'>('ALL');
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(6);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [isClearingAll, setIsClearingAll] = useState(false);
  const [imageErrors, setImageErrors] = useState<Record<string, boolean>>({});
  const [resolvedImages, setResolvedImages] = useState<Record<string, string>>({});
  const [isVerifyingChain, setIsVerifyingChain] = useState(false);
  const [chainStatusBanner, setChainStatusBanner] = useState<{ intact: boolean; message: string } | null>(null);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [exportingId, setExportingId] = useState<string | null>(null);

  const copyHash = (hash: string) => {
    navigator.clipboard.writeText(hash);
    setCopiedHash(hash);
    setTimeout(() => setCopiedHash(null), 2000);
  };

  const copyCmd = (cmd: string) => {
    navigator.clipboard.writeText(cmd);
    setCopiedCmd(cmd);
    setTimeout(() => setCopiedCmd(null), 2000);
  };

  const handleImageError = (imgKey: string) => {
    setImageErrors((prev) => ({ ...prev, [imgKey]: true }));
  };

  const handleDeleteIncident = async (id: string, e?: React.MouseEvent) => {
    e?.stopPropagation();
    if (!confirm('Are you sure you want to permanently delete this forensic incident record and disk artifacts?')) {
      return;
    }
    try {
      setDeletingId(id);
      await api.deleteIncident(id);
      onRefresh?.();
    } catch (err) {
      console.error('Failed to delete incident:', err);
      alert('Failed to delete incident from vault.');
    } finally {
      setDeletingId(null);
    }
  };

  const handleClearAll = async () => {
    if (!confirm(`Are you sure you want to purge ALL ${incidents.length} captured forensic incidents? Auditable cryptographic tombstones will be appended to preserve chain history.`)) {
      return;
    }
    try {
      setIsClearingAll(true);
      await api.clearAllIncidents();
      setChainStatusBanner(null);
      onRefresh?.();
    } catch (err) {
      console.error('Failed to clear incidents:', err);
      alert('Failed to clear vault.');
    } finally {
      setIsClearingAll(false);
    }
  };

  const handleVerifyChain = async () => {
    try {
      setIsVerifyingChain(true);
      const res = await api.verifyIncidentChain();
      const intact = Boolean(res?.chainIntact);
      const activeCount = res?.activeIncidents ?? res?.totalIncidents ?? 0;
      const tombstones = res?.tombstoneCount ?? 0;
      setChainStatusBanner({
        intact,
        message: intact
          ? `Forensic Chain Intact: ${activeCount} active incident(s), ${tombstones} tombstone(s) verified against external HMAC anchor.`
          : `Chain Verification Warning (${res?.status || 'TAMPERED'}): ${res?.brokenLinks?.length ?? 0} broken link(s), ${res?.mediaMismatches?.length ?? 0} media mismatch(es).`
      });
    } catch (err: any) {
      setChainStatusBanner({
        intact: false,
        message: err?.response?.data?.message || 'Failed to verify forensic chain.'
      });
    } finally {
      setIsVerifyingChain(false);
    }
  };

  const handleVerifyIncident = async (id: string, e?: React.MouseEvent) => {
    e?.stopPropagation();
    try {
      setVerifyingId(id);
      const res = await api.verifyIncident(id);
      const intact = Boolean(res?.signatureValid && res?.mediaIntact !== false);
      alert(
        intact
          ? `Incident ${id.substring(0, 8)} VERIFIED.\nSignature: Valid\nMedia Integrity: Intact\nEncrypted Metadata: ${res?.metadataEncrypted ? 'AES-256-GCM' : 'Plain'}`
          : `Incident ${id.substring(0, 8)} VERIFICATION FAILED.\nStatus: ${res?.status || 'MISMATCH'}`
      );
    } catch (err: any) {
      alert(err?.response?.data?.message || 'Failed to verify incident.');
    } finally {
      setVerifyingId(null);
    }
  };

  const handleExportIncident = async (id: string, processName: string, e?: React.MouseEvent) => {
    e?.stopPropagation();
    try {
      setExportingId(id);
      const data = await api.exportIncidentJson(id);
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `ifx-incident-${processName.replace(/[^a-zA-Z0-9._-]/g, '_')}-${id.substring(0, 8)}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (err: any) {
      alert(err?.response?.data?.message || 'Failed to export incident JSON.');
    } finally {
      setExportingId(null);
    }
  };

  // Counts
  const fullAdminCount = useMemo(
    () => incidents.filter((i) => i.elevationType === 'FullAdmin').length,
    [incidents]
  );
  const filteredUserCount = useMemo(
    () => incidents.filter((i) => i.elevationType !== 'FullAdmin').length,
    [incidents]
  );
  const audioCount = useMemo(
    () => incidents.filter((i) => i.audioStatus === 'Ready' || (i.audioDurationSeconds && i.audioDurationSeconds > 0)).length,
    [incidents]
  );

  // Filtered incidents
  const filteredIncidents = useMemo(() => {
    return incidents.filter((inc) => {
      if (elevationFilter === 'FullAdmin' && inc.elevationType !== 'FullAdmin') return false;
      if (elevationFilter === 'FilteredUser' && inc.elevationType === 'FullAdmin') return false;
      if (elevationFilter === 'AUDIO' && inc.audioStatus !== 'Ready' && (!inc.audioDurationSeconds || inc.audioDurationSeconds <= 0)) {
        return false;
      }

      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase().trim();
        const matchProcess = inc.processName?.toLowerCase().includes(q);
        const matchPid = inc.pid?.toString().includes(q);
        const matchHash = inc.sha256Hash?.toLowerCase().includes(q);
        const matchCmd = inc.commandLine?.toLowerCase().includes(q);
        const matchParent = inc.parentProcessName?.toLowerCase().includes(q);
        if (!matchProcess && !matchPid && !matchHash && !matchCmd && !matchParent) return false;
      }

      return true;
    });
  }, [incidents, elevationFilter, searchQuery]);

  // Pagination calculation
  const totalPages = Math.ceil(filteredIncidents.length / pageSize) || 1;
  const safeCurrentPage = Math.min(Math.max(currentPage, 1), totalPages);
  const startIndex = (safeCurrentPage - 1) * pageSize;
  const paginatedIncidents = filteredIncidents.slice(startIndex, startIndex + pageSize);

  const changePage = (p: number) => {
    setCurrentPage(p);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="space-y-4">
      {/* Sleek Operations & Filter Toolbar */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl p-3 px-4 shadow-xs flex flex-wrap items-center justify-between gap-3 transition-colors duration-200">
        {/* Left: Operational status badge & Quick Filter pills */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-400 text-xs font-mono font-bold tracking-wide mr-1">
            <span className="w-2 h-2 rounded-full bg-rose-500 animate-pulse"></span>
            FORENSIC VAULT SECURED
          </div>

          <div className="flex items-center space-x-1 bg-slate-100 dark:bg-slate-800/70 p-1 rounded-xl">
            <button
              onClick={() => { setElevationFilter('ALL'); setCurrentPage(1); }}
              className={`px-3 py-1 rounded-lg text-xs font-medium font-mono transition-all ${
                elevationFilter === 'ALL'
                  ? 'bg-white dark:bg-slate-900 text-rose-600 dark:text-rose-400 shadow-2xs font-bold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              All ({incidents.length})
            </button>

            <button
              onClick={() => { setElevationFilter('FullAdmin'); setCurrentPage(1); }}
              className={`px-3 py-1 rounded-lg text-xs font-medium font-mono transition-all ${
                elevationFilter === 'FullAdmin'
                  ? 'bg-white dark:bg-slate-900 text-rose-600 dark:text-rose-400 shadow-2xs font-bold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              FullAdmin ({fullAdminCount})
            </button>

            <button
              onClick={() => { setElevationFilter('FilteredUser'); setCurrentPage(1); }}
              className={`px-3 py-1 rounded-lg text-xs font-medium font-mono transition-all ${
                elevationFilter === 'FilteredUser'
                  ? 'bg-white dark:bg-slate-900 text-rose-600 dark:text-rose-400 shadow-2xs font-bold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              FilteredUser ({filteredUserCount})
            </button>

            <button
              onClick={() => { setElevationFilter('AUDIO'); setCurrentPage(1); }}
              className={`px-3 py-1 rounded-lg text-xs font-medium font-mono transition-all ${
                elevationFilter === 'AUDIO'
                  ? 'bg-white dark:bg-slate-900 text-rose-600 dark:text-rose-400 shadow-2xs font-bold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              With Audio ({audioCount})
            </button>
          </div>
        </div>

        {/* Right: Search, PageSize & Purge */}
        <div className="flex items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search process, PID, hash..."
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setCurrentPage(1);
              }}
              className="w-56 pl-8 pr-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl focus:outline-hidden focus:ring-1 focus:ring-rose-500 text-slate-900 dark:text-slate-100 placeholder:text-slate-400"
            />
          </div>

          <div className="flex items-center space-x-1 bg-slate-100 dark:bg-slate-800/70 p-1 rounded-xl text-xs font-mono">
            {[6, 12, 24].map((sz) => (
              <button
                key={sz}
                onClick={() => {
                  setPageSize(sz);
                  setCurrentPage(1);
                }}
                className={`px-2 py-0.5 rounded-lg transition-all ${
                  pageSize === sz
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white font-bold shadow-2xs'
                    : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                }`}
              >
                {sz}/p
              </button>
            ))}
          </div>

          <button
            onClick={handleVerifyChain}
            disabled={isVerifyingChain}
            className="px-3 py-1.5 text-xs font-mono font-medium rounded-xl border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-100 dark:hover:bg-emerald-900/50 transition flex items-center gap-1.5 disabled:opacity-50"
            title="Verify SHA-256 hash chain, tombstones, external HMAC anchor, and media hashes"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>{isVerifyingChain ? 'Verifying...' : 'Verify Chain'}</span>
          </button>

          {incidents.length > 0 && (
            <button
              onClick={handleClearAll}
              disabled={isClearingAll}
              className="px-3 py-1.5 text-xs font-mono font-medium rounded-xl border border-rose-200 dark:border-rose-900/60 bg-rose-50/70 dark:bg-rose-950/30 text-rose-600 dark:text-rose-400 hover:bg-rose-100 dark:hover:bg-rose-900/50 transition flex items-center gap-1.5 disabled:opacity-50"
              title="Purge all forensic incident artifacts (appends cryptographic tombstones)"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>{isClearingAll ? 'Purging...' : 'Purge All'}</span>
            </button>
          )}
        </div>
      </div>

      {chainStatusBanner && (
        <div
          className={`px-4 py-2.5 rounded-xl border text-xs font-mono flex items-center justify-between ${
            chainStatusBanner.intact
              ? 'bg-emerald-50/80 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-800 text-emerald-800 dark:text-emerald-300'
              : 'bg-rose-50/80 dark:bg-rose-950/30 border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-300'
          }`}
        >
          <span>{chainStatusBanner.message}</span>
          <button
            onClick={() => setChainStatusBanner(null)}
            className="text-[10px] underline ml-3 opacity-75 hover:opacity-100"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Incidents List */}
      {filteredIncidents.length === 0 ? (
        <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl p-12 text-center text-xs font-mono text-slate-500 dark:text-slate-400 shadow-xs">
          {searchQuery || elevationFilter !== 'ALL' ? (
            <div className="space-y-3">
              <Filter className="w-8 h-8 mx-auto text-slate-400" />
              <p>No incidents match the active search query or filter criteria.</p>
              <button
                onClick={() => {
                  setSearchQuery('');
                  setElevationFilter('ALL');
                }}
                className="px-3 py-1.5 bg-rose-50 dark:bg-rose-500/10 text-rose-600 dark:text-rose-400 rounded-xl border border-rose-200 dark:border-rose-500/30 text-xs font-mono hover:bg-rose-100 transition"
              >
                Reset Filters
              </button>
            </div>
          ) : (
            <div className="space-y-2">
              <ShieldCheck className="w-8 h-8 mx-auto text-emerald-500" />
              <p>No administrative executions logged yet.</p>
              <p className="text-[11px] text-slate-400">Launch an elevated process or click "Simulate Alert" above to test the forensic capture pipeline.</p>
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          {paginatedIncidents.map((incident) => {
            const snapshotUrl = api.getIncidentImage(incident.id, 'snapshot');
            const webcamUrl = api.getIncidentImage(incident.id, 'webcam');
            const audioUrl = api.getIncidentAudioUrl(incident.id);
            const snapKey = `${incident.id}-snap`;
            const camKey = `${incident.id}-cam`;

            return (
              <div
                key={incident.id}
                className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl overflow-hidden shadow-xs dark:shadow-xl transition-colors duration-200"
              >
                {/* Incident Header */}
                <div className="p-3.5 px-4 bg-slate-50/80 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center space-x-3">
                    <span className="p-2 rounded-xl bg-rose-50 dark:bg-rose-500/10 text-rose-600 dark:text-rose-500 border border-rose-200 dark:border-rose-500/30">
                      <ShieldAlert className="w-4 h-4" />
                    </span>
                    <div>
                      <div className="font-bold text-sm text-slate-900 dark:text-slate-100 flex items-center gap-2">
                        <span>{incident.processName}</span>
                        <span className="text-[11px] font-mono text-rose-700 dark:text-rose-400 px-2 py-0.5 rounded-md bg-rose-100 dark:bg-rose-500/20 border border-rose-200 dark:border-rose-500/30 font-bold">
                          PID: {incident.pid}
                        </span>
                        <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                          (Parent: {incident.parentProcessName || 'Unknown'} / PPID: {incident.parentPid})
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 flex items-center gap-2 mt-0.5">
                        <Clock className="w-3 h-3 text-slate-400" />
                        <span>{new Date(incident.timestamp).toLocaleString()}</span>
                        <span>•</span>
                        <span
                          className={`font-semibold ${
                            incident.elevationType === 'FullAdmin'
                              ? 'text-rose-600 dark:text-rose-400'
                              : 'text-amber-600 dark:text-amber-400'
                          }`}
                        >
                          Elevation: {incident.elevationType}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center space-x-2">
                    {/* Discord Status Badge */}
                    <div
                      className={`flex items-center space-x-1.5 px-2.5 py-1 rounded-xl text-xs font-mono border font-medium ${
                        incident.discordDeliveryStatus === 'Delivered'
                          ? 'bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-200 dark:border-emerald-500/30'
                          : incident.discordDeliveryStatus === 'Failed'
                          ? 'bg-rose-50 dark:bg-rose-500/10 text-rose-700 dark:text-rose-400 border-rose-200 dark:border-rose-500/30'
                          : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-700'
                        }`}
                    >
                      <Send className="w-3 h-3" />
                      <span>Discord: {incident.discordDeliveryStatus}</span>
                    </div>

                    {/* Verify Single Incident */}
                    <button
                      onClick={(e) => handleVerifyIncident(incident.id, e)}
                      disabled={verifyingId === incident.id}
                      className="p-1.5 rounded-xl text-slate-400 hover:text-emerald-600 hover:bg-emerald-50 dark:hover:bg-emerald-950/40 border border-transparent hover:border-emerald-200 dark:hover:border-emerald-800 transition"
                      title="Verify cryptographic signature and media integrity"
                    >
                      <ShieldCheck className="w-4 h-4" />
                    </button>

                    {/* Export Incident JSON */}
                    <button
                      onClick={(e) => handleExportIncident(incident.id, incident.processName, e)}
                      disabled={exportingId === incident.id}
                      className="p-1.5 rounded-xl text-slate-400 hover:text-blue-600 hover:bg-blue-50 dark:hover:bg-blue-950/40 border border-transparent hover:border-blue-200 dark:hover:border-blue-800 transition"
                      title="Export incident forensic bundle as JSON"
                    >
                      <Download className="w-4 h-4" />
                    </button>

                    {/* Delete Incident Button */}
                    <button
                      onClick={(e) => handleDeleteIncident(incident.id, e)}
                      disabled={deletingId === incident.id}
                      className="p-1.5 rounded-xl text-slate-400 hover:text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/40 border border-transparent hover:border-rose-200 dark:hover:border-rose-800 transition"
                      title="Purge incident media & append auditable tombstone"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>

                {/* Incident Body */}
                <div className="p-4 space-y-4">
                  {/* Metadata Row */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono bg-slate-50 dark:bg-slate-950/40 p-3 rounded-xl border border-slate-200 dark:border-slate-800/80">
                    <div>
                      <div className="flex items-center justify-between text-slate-500 dark:text-slate-400 text-[10px] font-bold mb-1">
                        <span className="flex items-center gap-1">
                          <Terminal className="w-3 h-3" />
                          COMMAND LINE:
                        </span>
                        {(incident.commandLine || incident.executablePath) && (
                          <button
                            onClick={() => copyCmd(incident.commandLine || incident.executablePath)}
                            className="p-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition"
                            title="Copy Command Line"
                          >
                            {copiedCmd === (incident.commandLine || incident.executablePath) ? (
                              <Check className="w-3 h-3 text-emerald-600 dark:text-emerald-400" />
                            ) : (
                              <Copy className="w-3 h-3" />
                            )}
                          </button>
                        )}
                      </div>
                      <div className="text-slate-800 dark:text-slate-200 break-all font-medium text-[11px] leading-relaxed">
                        {incident.commandLine || incident.executablePath}
                      </div>
                    </div>

                    <div>
                      <div className="flex items-center justify-between text-slate-500 dark:text-slate-400 text-[10px] font-bold mb-1">
                        <span className="flex items-center gap-1">
                          <Hash className="w-3 h-3" />
                          SHA-256 HASH:
                        </span>
                        {incident.sha256Hash && (
                          <button
                            onClick={() => copyHash(incident.sha256Hash)}
                            className="p-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition"
                            title="Copy Hash"
                          >
                            {copiedHash === incident.sha256Hash ? (
                              <Check className="w-3 h-3 text-emerald-600 dark:text-emerald-400" />
                            ) : (
                              <Copy className="w-3 h-3" />
                            )}
                          </button>
                        )}
                      </div>
                      <div className="text-slate-800 dark:text-slate-300 break-all text-[11px] font-medium">
                        {incident.sha256Hash || 'Unavailable'}
                      </div>
                    </div>
                  </div>

                  {/* Dual Visual Evidence Preview (<500ms parallel capture) */}
                  <div>
                    <div className="text-xs font-mono font-bold text-slate-700 dark:text-slate-300 mb-2 flex items-center gap-1.5">
                      <span>PARALLEL STAGE A FORENSIC VISUALS (&lt;500ms):</span>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      {/* Screen Snapshot */}
                      <div className="relative group bg-slate-100 dark:bg-slate-950 rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden shadow-2xs">
                        <div className="p-2.5 border-b border-slate-200 dark:border-slate-800/80 flex items-center justify-between text-[11px] font-mono text-slate-700 dark:text-slate-400 bg-white/70 dark:bg-slate-900/60 font-semibold">
                          <span className="flex items-center gap-1.5">
                            <Monitor className="w-3.5 h-3.5 text-blue-600 dark:text-cyan-400" />
                            Screen Snapshot (Opt-In, Encrypted)
                          </span>
                          {!imageErrors[snapKey] && (
                            <button
                              onClick={() =>
                                setSelectedImage({
                                  url: resolvedImages[snapKey] || snapshotUrl,
                                  title: `Screen Snapshot • ${incident.processName} (PID ${incident.pid})`,
                                  subtitle: incident.commandLine || incident.executablePath
                                })
                              }
                              className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-200"
                              title="Enlarge"
                            >
                              <Maximize2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>

                        {imageErrors[snapKey] ? (
                          <div className="w-full h-44 flex flex-col items-center justify-center bg-slate-100 dark:bg-slate-950/70 text-slate-400 dark:text-slate-500 text-xs font-mono">
                            <ImageOff className="w-7 h-7 mb-1.5 opacity-50" />
                            <span>Screen snapshot unavailable or pruned</span>
                          </div>
                        ) : (
                          <AuthenticatedVaultImage
                            src={snapshotUrl}
                            alt="Desktop Snapshot"
                            onError={() => handleImageError(snapKey)}
                            onResolved={(blobUrl) => setResolvedImages((prev) => ({ ...prev, [snapKey]: blobUrl }))}
                            className="w-full h-44 object-cover cursor-pointer group-hover:opacity-90 transition"
                            onClick={(blobUrl) =>
                              setSelectedImage({
                                url: blobUrl,
                                title: `Screen Snapshot • ${incident.processName} (PID ${incident.pid})`,
                                subtitle: incident.commandLine || incident.executablePath
                              })
                            }
                          />
                        )}
                      </div>

                      {/* Webcam Capture */}
                      <div className="relative group bg-slate-100 dark:bg-slate-950 rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden shadow-2xs">
                        <div className="p-2.5 border-b border-slate-200 dark:border-slate-800/80 flex items-center justify-between text-[11px] font-mono text-slate-700 dark:text-slate-400 bg-white/70 dark:bg-slate-900/60 font-semibold">
                          <span className="flex items-center gap-1.5">
                            <Camera className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />
                            Webcam Frame (Opt-In, Encrypted)
                          </span>
                          {!imageErrors[camKey] && (
                            <button
                              onClick={() =>
                                setSelectedImage({
                                  url: resolvedImages[camKey] || webcamUrl,
                                  title: `Webcam Photo • ${incident.processName} (PID ${incident.pid})`,
                                  subtitle: `Timestamp: ${new Date(incident.timestamp).toLocaleString()}`
                                })
                              }
                              className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-200"
                              title="Enlarge"
                            >
                              <Maximize2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>

                        {imageErrors[camKey] ? (
                          <div className="w-full h-44 flex flex-col items-center justify-center bg-slate-100 dark:bg-slate-950/70 text-slate-400 dark:text-slate-500 text-xs font-mono">
                            <ImageOff className="w-7 h-7 mb-1.5 opacity-50" />
                            <span>Webcam frame unavailable or pruned</span>
                          </div>
                        ) : (
                          <AuthenticatedVaultImage
                            src={webcamUrl}
                            alt="Webcam Capture"
                            onError={() => handleImageError(camKey)}
                            onResolved={(blobUrl) => setResolvedImages((prev) => ({ ...prev, [camKey]: blobUrl }))}
                            className="w-full h-44 object-cover cursor-pointer group-hover:opacity-90 transition"
                            onClick={(blobUrl) =>
                              setSelectedImage({
                                url: blobUrl,
                                title: `Webcam Photo • ${incident.processName} (PID ${incident.pid})`,
                                subtitle: `Timestamp: ${new Date(incident.timestamp).toLocaleString()}`
                              })
                            }
                          />
                        )}
                      </div>
                    </div>
                  </div>

                  {/* Parallel Stage B: Silent Local Ambient Audio Player */}
                  <div>
                    <div className="text-xs font-mono font-bold text-slate-700 dark:text-slate-300 mb-2 flex items-center gap-1.5">
                      <span>STAGE B LOCAL AUDIO EVIDENCE (OPT-IN, ENCRYPTED):</span>
                    </div>

                    <AudioPlayer
                      audioUrl={audioUrl}
                      audioStatus={incident.audioStatus}
                      durationSeconds={incident.audioDurationSeconds}
                    />
                  </div>
                </div>
              </div>
            );
          })}

          {/* Clean Pagination Control */}
          {totalPages > 1 && (
            <div className="flex flex-wrap items-center justify-between gap-3 p-3.5 px-4 bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl shadow-xs text-xs font-mono">
              <div className="text-slate-500 dark:text-slate-400">
                Showing <span className="font-bold text-slate-800 dark:text-slate-200">{startIndex + 1}</span>–
                <span className="font-bold text-slate-800 dark:text-slate-200">
                  {Math.min(startIndex + pageSize, filteredIncidents.length)}
                </span>{' '}
                of <span className="font-bold text-slate-800 dark:text-slate-200">{filteredIncidents.length}</span> incidents
              </div>

              <div className="flex items-center space-x-1.5">
                <button
                  onClick={() => changePage(Math.max(safeCurrentPage - 1, 1))}
                  disabled={safeCurrentPage === 1}
                  className="px-2.5 py-1 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-100 dark:hover:bg-slate-800 transition flex items-center gap-1"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                  <span>Previous</span>
                </button>

                {Array.from({ length: totalPages }, (_, i) => i + 1).map((pageNum) => {
                  // If lots of pages, display around current page
                  if (
                    totalPages > 7 &&
                    pageNum !== 1 &&
                    pageNum !== totalPages &&
                    Math.abs(pageNum - safeCurrentPage) > 2
                  ) {
                    if (pageNum === 2 || pageNum === totalPages - 1) {
                      return <span key={pageNum} className="px-1 text-slate-400">...</span>;
                    }
                    return null;
                  }

                  return (
                    <button
                      key={pageNum}
                      onClick={() => changePage(pageNum)}
                      className={`w-7 h-7 rounded-xl font-bold transition text-xs ${
                        safeCurrentPage === pageNum
                          ? 'bg-rose-600 text-white shadow-2xs'
                          : 'border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      {pageNum}
                    </button>
                  );
                })}

                <button
                  onClick={() => changePage(Math.min(safeCurrentPage + 1, totalPages))}
                  disabled={safeCurrentPage === totalPages}
                  className="px-2.5 py-1 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-100 dark:hover:bg-slate-800 transition flex items-center gap-1"
                >
                  <span>Next</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Lightbox Zoom Modal */}
      {selectedImage && (
        <LightboxModal
          isOpen={true}
          onClose={() => setSelectedImage(null)}
          imageUrl={selectedImage.url}
          title={selectedImage.title}
          subtitle={selectedImage.subtitle}
        />
      )}
    </div>
  );
};
