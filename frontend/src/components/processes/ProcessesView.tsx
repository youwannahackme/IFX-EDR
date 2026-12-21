import React, { useState, useMemo } from 'react';
import {
  Search,
  Shield,
  ShieldAlert,
  Skull,
  Pause,
  Play,
  CheckCircle,
  Copy,
  Check,
  Cpu,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
  ChevronLeft,
  ChevronRight,
  CheckCircle2,
  XCircle
} from 'lucide-react';
import type { ProcessDto } from '../../types';
import { api } from '../../services/api';

interface ProcessesViewProps {
  processes: ProcessDto[];
  onRefresh: () => void;
}

type SortField = 'name' | 'pid' | 'workingSetMb' | 'threadCount' | 'isElevated';
type SortOrder = 'asc' | 'desc';

export const ProcessesView: React.FC<ProcessesViewProps> = ({ processes, onRefresh }) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [filterElevatedOnly, setFilterElevatedOnly] = useState(false);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [actionLoadingPid, setActionLoadingPid] = useState<number | null>(null);
  const [sortField, setSortField] = useState<SortField>('workingSetMb');
  const [sortOrder, setSortOrder] = useState<SortOrder>('desc');
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(30);
  const [toast, setToast] = useState<{ message: string; type: 'success' | 'error' } | null>(null);

  const showToast = (message: string, type: 'success' | 'error' = 'success') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 3500);
  };

  const handleSort = (field: SortField) => {
    if (sortField === field) {
      setSortOrder(prev => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortOrder(field === 'name' || field === 'pid' ? 'asc' : 'desc');
    }
  };

  const filteredAndSortedProcesses = useMemo(() => {
    const filtered = processes.filter((p) => {
      const q = searchTerm.toLowerCase();
      const matchesSearch =
        p.name.toLowerCase().includes(q) ||
        p.pid.toString().includes(q) ||
        (p.executablePath && p.executablePath.toLowerCase().includes(q)) ||
        (p.sha256 && p.sha256.toLowerCase().includes(q));

      const matchesElevated = filterElevatedOnly ? p.isElevated : true;
      return matchesSearch && matchesElevated;
    });

    return filtered.sort((a, b) => {
      let comparison = 0;
      if (sortField === 'name') {
        comparison = a.name.localeCompare(b.name);
      } else if (sortField === 'pid') {
        comparison = a.pid - b.pid;
      } else if (sortField === 'workingSetMb') {
        comparison = a.workingSetMb - b.workingSetMb;
      } else if (sortField === 'threadCount') {
        comparison = a.threadCount - b.threadCount;
      } else if (sortField === 'isElevated') {
        comparison = (a.isElevated ? 1 : 0) - (b.isElevated ? 1 : 0);
      }
      return sortOrder === 'asc' ? comparison : -comparison;
    });
  }, [processes, searchTerm, filterElevatedOnly, sortField, sortOrder]);

  const totalPages = Math.ceil(filteredAndSortedProcesses.length / pageSize) || 1;
  const safeCurrentPage = Math.min(Math.max(currentPage, 1), totalPages);
  const startIndex = (safeCurrentPage - 1) * pageSize;
  const paginatedProcesses = filteredAndSortedProcesses.slice(startIndex, startIndex + pageSize);

  const handleKill = async (pid: number, name: string) => {
    if (!window.confirm(`Are you sure you want to terminate process '${name}' (PID: ${pid})?`)) return;
    try {
      setActionLoadingPid(pid);
      await api.killProcess(pid);
      showToast(`Process '${name}' (PID ${pid}) terminated successfully.`);
      onRefresh();
    } catch (err: any) {
      showToast(err?.response?.data?.message || 'Failed to terminate process', 'error');
    } finally {
      setActionLoadingPid(null);
    }
  };

  const handleSuspend = async (pid: number, name: string) => {
    try {
      setActionLoadingPid(pid);
      await api.suspendProcess(pid);
      showToast(`Process '${name}' (PID ${pid}) threads suspended.`);
    } catch (err: any) {
      showToast(err?.response?.data?.message || 'Failed to suspend process', 'error');
    } finally {
      setActionLoadingPid(null);
    }
  };

  const handleResume = async (pid: number, name: string) => {
    try {
      setActionLoadingPid(pid);
      await api.resumeProcess(pid);
      showToast(`Process '${name}' (PID ${pid}) resumed execution.`);
    } catch (err: any) {
      showToast(err?.response?.data?.message || 'Failed to resume process', 'error');
    } finally {
      setActionLoadingPid(null);
    }
  };

  const handleWhitelist = async (sha256: string, name: string) => {
    if (!sha256) {
      showToast('SHA-256 hash unavailable for this process.', 'error');
      return;
    }
    try {
      await api.whitelistHash(sha256, name, 'Whitelisted by operator from Process Tree');
      showToast(`SHA-256 for '${name}' added to trusted whitelist.`);
    } catch (err: any) {
      showToast(err?.response?.data?.message || 'Failed to whitelist hash', 'error');
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedHash(text);
    setTimeout(() => setCopiedHash(null), 2000);
  };

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) {
      return <ArrowUpDown className="w-3 h-3 text-slate-400 ml-1 inline opacity-40 group-hover:opacity-100" />;
    }
    return sortOrder === 'asc' ? (
      <ArrowUp className="w-3 h-3 text-rose-500 ml-1 inline" />
    ) : (
      <ArrowDown className="w-3 h-3 text-rose-500 ml-1 inline" />
    );
  };

  return (
    <div className="space-y-3">
      {/* Toast Notification Banner */}
      {toast && (
        <div
          className={`flex items-center justify-between px-4 py-2 rounded-xl text-xs font-mono font-medium border transition-all animate-fade-in ${
            toast.type === 'success'
              ? 'bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-200 dark:border-emerald-500/30'
              : 'bg-rose-50 dark:bg-rose-500/10 text-rose-700 dark:text-rose-400 border-rose-200 dark:border-rose-500/30'
          }`}
        >
          <div className="flex items-center space-x-2">
            {toast.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
            ) : (
              <XCircle className="w-4 h-4 text-rose-600 dark:text-rose-400" />
            )}
            <span>{toast.message}</span>
          </div>
          <button onClick={() => setToast(null)} className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 text-xs">
            ✕
          </button>
        </div>
      )}

      {/* Search & Filter Bar */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 shadow-xs dark:shadow-xl transition-colors duration-200">
        <div className="flex items-center space-x-3 flex-1 max-w-md">
          <div className="relative w-full">
            <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-400" />
            <input
              type="text"
              placeholder="Search by name, PID, path, or SHA-256..."
              value={searchTerm}
              onChange={(e) => {
                setSearchTerm(e.target.value);
                setCurrentPage(1);
              }}
              className="w-full pl-9 pr-4 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl text-xs font-mono text-slate-800 dark:text-slate-200 placeholder-slate-400 focus:outline-hidden focus:ring-1 focus:ring-rose-500 shadow-2xs"
            />
          </div>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={() => {
              setFilterElevatedOnly(!filterElevatedOnly);
              setCurrentPage(1);
            }}
            className={`flex items-center space-x-2 px-3 py-1.5 rounded-xl text-xs font-mono font-medium border transition ${
              filterElevatedOnly
                ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border-rose-300 dark:border-rose-500/50 font-bold'
                : 'bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <ShieldAlert className="w-3.5 h-3.5 text-rose-600 dark:text-rose-500" />
            <span>Elevated Admin Only ({processes.filter((p) => p.isElevated).length})</span>
          </button>

          <div className="flex items-center space-x-1 bg-slate-100 dark:bg-slate-800/70 p-1 rounded-xl text-xs font-mono">
            {[30, 60, 120].map((sz) => (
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

          <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
            Showing: <span className="text-slate-900 dark:text-slate-100 font-bold">{filteredAndSortedProcesses.length}</span> / {processes.length}
          </span>
        </div>
      </div>

      {/* Process Table */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl overflow-hidden shadow-xs dark:shadow-xl transition-colors duration-200">
        <div className="overflow-x-auto overflow-y-auto max-h-[calc(100vh-210px)]">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/80 sticky top-0 z-10 border-b border-slate-200 dark:border-slate-800 font-mono text-slate-600 dark:text-slate-400 font-bold select-none">
              <tr>
                <th
                  onClick={() => handleSort('pid')}
                  className="py-2.5 px-4 cursor-pointer hover:text-slate-900 dark:hover:text-slate-200 group"
                >
                  PID / PPID {renderSortIcon('pid')}
                </th>
                <th
                  onClick={() => handleSort('name')}
                  className="py-2.5 px-4 cursor-pointer hover:text-slate-900 dark:hover:text-slate-200 group"
                >
                  Process Name & Path {renderSortIcon('name')}
                </th>
                <th
                  onClick={() => handleSort('isElevated')}
                  className="py-2.5 px-4 cursor-pointer hover:text-slate-900 dark:hover:text-slate-200 group"
                >
                  Integrity Level {renderSortIcon('isElevated')}
                </th>
                <th
                  onClick={() => handleSort('workingSetMb')}
                  className="py-2.5 px-4 cursor-pointer hover:text-slate-900 dark:hover:text-slate-200 group"
                >
                  RAM / Threads {renderSortIcon('workingSetMb')}
                </th>
                <th className="py-2.5 px-4">SHA-256 Hash</th>
                <th className="py-2.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60 font-mono">
              {paginatedProcesses.map((p) => (
                <tr key={p.pid} className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition">
                  <td className="py-2 px-4 font-semibold text-slate-900 dark:text-slate-300">
                    <span className="text-rose-600 dark:text-rose-400 font-bold">{p.pid}</span>
                    <span className="text-slate-400 text-[10px] ml-1.5">(PPID: {p.parentPid})</span>
                  </td>

                  <td className="py-2 px-4">
                    <div className="font-bold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                      <Cpu className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                      <span>{p.name}</span>
                    </div>
                    <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate max-w-xs" title={p.executablePath}>
                      {p.executablePath || 'System Native Component'}
                    </div>
                  </td>

                  <td className="py-2 px-4">
                    {p.isElevated ? (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-bold bg-rose-100 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40">
                        <ShieldAlert className="w-3 h-3 text-rose-600 dark:text-rose-500" />
                        ADMIN
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-medium bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border border-slate-200 dark:border-slate-700">
                        <Shield className="w-3 h-3 text-slate-400" />
                        {p.elevationType}
                      </span>
                    )}
                  </td>

                  <td className="py-2 px-4 text-slate-700 dark:text-slate-300">
                    <div className="font-semibold">{p.workingSetMb.toLocaleString()} MB</div>
                    <div className="text-[10px] text-slate-400">{p.threadCount} threads</div>
                  </td>

                  <td className="py-2 px-4">
                    {p.sha256 ? (
                      <div className="flex items-center space-x-1.5">
                        <span className="text-[11px] text-slate-500 dark:text-slate-400 truncate w-28" title={p.sha256}>
                          {p.sha256.substring(0, 12)}...
                        </span>
                        <button
                          onClick={() => copyToClipboard(p.sha256)}
                          className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition"
                          title="Copy SHA-256"
                        >
                          {copiedHash === p.sha256 ? (
                            <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                    ) : (
                      <span className="text-slate-400 text-[10px]">—</span>
                    )}
                  </td>

                  <td className="py-2 px-4 text-right">
                    <div className="flex items-center justify-end space-x-1">
                      <button
                        onClick={() => handleWhitelist(p.sha256, p.name)}
                        disabled={!p.sha256}
                        className="p-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-emerald-50 dark:hover:bg-emerald-950/40 text-slate-600 dark:text-slate-400 hover:text-emerald-600 dark:hover:text-emerald-400 border border-slate-200 dark:border-slate-700 hover:border-emerald-300 dark:hover:border-emerald-600 transition disabled:opacity-30"
                        title="Add SHA-256 to Whitelist"
                      >
                        <CheckCircle className="w-3.5 h-3.5" />
                      </button>

                      <button
                        onClick={() => handleSuspend(p.pid, p.name)}
                        className="p-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-amber-50 dark:hover:bg-amber-950/40 text-slate-600 dark:text-slate-400 hover:text-amber-600 dark:hover:text-amber-400 border border-slate-200 dark:border-slate-700 hover:border-amber-300 dark:hover:border-amber-600 transition"
                        title="Suspend Process"
                      >
                        <Pause className="w-3.5 h-3.5" />
                      </button>

                      <button
                        onClick={() => handleResume(p.pid, p.name)}
                        className="p-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-cyan-50 dark:hover:bg-cyan-950/40 text-slate-600 dark:text-slate-400 hover:text-cyan-600 dark:hover:text-cyan-400 border border-slate-200 dark:border-slate-700 hover:border-cyan-300 dark:hover:border-cyan-600 transition"
                        title="Resume Process"
                      >
                        <Play className="w-3.5 h-3.5" />
                      </button>

                      <button
                        onClick={() => handleKill(p.pid, p.name)}
                        disabled={actionLoadingPid === p.pid}
                        className="p-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-rose-50 dark:hover:bg-rose-950/40 text-slate-600 dark:text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 border border-slate-200 dark:border-slate-700 hover:border-rose-300 dark:hover:border-rose-600 transition disabled:opacity-50"
                        title="Kill Process"
                      >
                        <Skull className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Pagination Controls */}
        {totalPages > 1 && (
          <div className="flex flex-wrap items-center justify-between gap-3 p-3 px-4 bg-slate-50 dark:bg-slate-950/70 border-t border-slate-200 dark:border-slate-800 text-xs font-mono">
            <div className="text-slate-500 dark:text-slate-400">
              Showing <span className="font-bold text-slate-800 dark:text-slate-200">{startIndex + 1}</span>–
              <span className="font-bold text-slate-800 dark:text-slate-200">
                {Math.min(startIndex + pageSize, filteredAndSortedProcesses.length)}
              </span>{' '}
              of <span className="font-bold text-slate-800 dark:text-slate-200">{filteredAndSortedProcesses.length}</span> processes
            </div>

            <div className="flex items-center space-x-1.5">
              <button
                onClick={() => setCurrentPage((p) => Math.max(p - 1, 1))}
                disabled={safeCurrentPage === 1}
                className="px-2.5 py-1 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-100 dark:hover:bg-slate-800 transition flex items-center gap-1"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Previous</span>
              </button>

              {Array.from({ length: totalPages }, (_, i) => i + 1).map((pageNum) => {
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
                    onClick={() => setCurrentPage(pageNum)}
                    className={`w-7 h-7 rounded-xl font-bold transition text-xs ${
                      safeCurrentPage === pageNum
                        ? 'bg-rose-600 text-white shadow-2xs'
                        : 'border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    {pageNum}
                  </button>
                );
              })}

              <button
                onClick={() => setCurrentPage((p) => Math.min(p + 1, totalPages))}
                disabled={safeCurrentPage === totalPages}
                className="px-2.5 py-1 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-100 dark:hover:bg-slate-800 transition flex items-center gap-1"
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
