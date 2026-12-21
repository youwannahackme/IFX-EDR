import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import {
  Key,
  FolderTree,
  Calendar,
  Database,
  Search,
  CheckCircle2,
  ShieldCheck,
  AlertTriangle,
  FileQuestion,
  Skull,
  Trash2,
  Copy,
  Check,
  Code2,
  MapPin,
  X,
  FileCode,
  ShieldAlert,
  ExternalLink,
  RefreshCw,
  Cpu,
  Shield,
  Layers
} from 'lucide-react';
import type { PersistenceItem, DetailedFileVerification } from '../../types';
import { api } from '../../services/api';

interface PersistenceViewProps {
  items: PersistenceItem[];
  onRefresh: () => void;
  includeSystemTasks?: boolean;
  onToggleIncludeSystem?: (val: boolean) => void;
  isLoading?: boolean;
}

type CategoryTab = 'all' | 'Registry' | 'StartupFolder' | 'ScheduledTask' | 'WmiConsumer' | 'DllExtension';
type SignatureFilter = 'all' | 'Verified_Microsoft' | 'Verified_ThirdParty' | 'Unsigned' | 'File_Missing';

export const PersistenceView: React.FC<PersistenceViewProps> = ({
  items,
  onRefresh,
  isLoading = false
}) => {
  const [selectedCategory, setSelectedCategory] = useState<CategoryTab>('all');
  const [selectedSigFilter, setSelectedSigFilter] = useState<SignatureFilter>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [actionLoadingId, setActionLoadingId] = useState<string | null>(null);
  const [copiedText, setCopiedText] = useState<string | null>(null);

  // Inspector Modal State
  const [inspectItem, setInspectItem] = useState<PersistenceItem | null>(null);
  const [modalTab, setModalTab] = useState<'command' | 'verify' | 'location'>('command');
  const [verifyResult, setVerifyResult] = useState<DetailedFileVerification | null>(null);
  const [verifyLoading, setVerifyLoading] = useState(false);
  const [verifyTargetPath, setVerifyTargetPath] = useState('');

  useEffect(() => {
    if (!inspectItem) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setInspectItem(null);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [inspectItem]);

  const runItemVerify = async (path: string) => {
    if (!path) return;
    setVerifyTargetPath(path);
    setVerifyLoading(true);
    setVerifyResult(null);
    try {
      const res = await api.verifyPersistenceFile(path, true);
      setVerifyResult(res);
    } catch {
      setVerifyResult(null);
    } finally {
      setVerifyLoading(false);
    }
  };

  // Filter out any unintended header rows from schtasks CSV
  const validItems = items.filter(
    (item) =>
      item.name.toLowerCase() !== 'taskname' &&
      item.command.toLowerCase() !== 'task to run' &&
      item.name.toLowerCase() !== 'task to run'
  );

  const regCount = validItems.filter((i) => i.category === 'Registry').length;
  const startupCount = validItems.filter((i) => i.category === 'StartupFolder').length;
  const taskCount = validItems.filter((i) => i.category === 'ScheduledTask').length;
  const wmiCount = validItems.filter((i) => i.category === 'WmiConsumer').length;
  const dllCount = validItems.filter((i) => i.category === 'DllExtension').length;

  const unsignedCount = validItems.filter(
    (i) => i.signatureStatus === 'Unsigned' || i.signatureStatus === 'Untrusted_Root' || i.signatureStatus === 'Tampered'
  ).length;
  const missingCount = validItems.filter((i) => i.signatureStatus === 'File_Missing').length;

  const filteredItems = validItems.filter((item) => {
    // 1. Category Filter
    if (selectedCategory !== 'all' && item.category !== selectedCategory) {
      return false;
    }

    // 2. Signature Filter
    if (selectedSigFilter !== 'all') {
      if (selectedSigFilter === 'Unsigned') {
        if (
          item.signatureStatus !== 'Unsigned' &&
          item.signatureStatus !== 'Untrusted_Root' &&
          item.signatureStatus !== 'Tampered'
        ) return false;
      } else if (item.signatureStatus !== selectedSigFilter) {
        return false;
      }
    }

    // 3. Text Search Filter
    const query = searchTerm.toLowerCase();
    return (
      item.name.toLowerCase().includes(query) ||
      item.command.toLowerCase().includes(query) ||
      item.targetPath.toLowerCase().includes(query) ||
      item.location.toLowerCase().includes(query) ||
      item.signer.toLowerCase().includes(query) ||
      item.sha256.toLowerCase().includes(query)
    );
  });

  const handleDelete = async (item: PersistenceItem) => {
    const confirmMsg = `Permanently delete and unregister this persistence item?\n\nEntry Name: ${item.name}\nCategory: ${item.category}\nLocation: ${item.location}\nTarget: ${item.targetPath || item.command}`;
    if (!window.confirm(confirmMsg)) return;

    try {
      setActionLoadingId(item.id);
      await api.deletePersistenceItem({
        category: item.category,
        location: item.location,
        name: item.name,
        targetPath: item.targetPath
      });
      alert(`Persistence entry '${item.name}' removed successfully.`);
      if (inspectItem?.id === item.id) {
        setInspectItem(null);
      }
      onRefresh();
    } catch (err: any) {
      alert(err?.response?.data?.message || 'Failed to remove persistence entry');
    } finally {
      setActionLoadingId(null);
    }
  };

  const copyToClipboard = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopiedText(label);
    setTimeout(() => setCopiedText(null), 2000);
  };

  const renderSignatureCell = (status: string, signer: string) => {
    let badge;
    let subtitle = signer;

    switch (status) {
      case 'Verified_Microsoft':
        badge = (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-300 dark:border-emerald-500/30 whitespace-nowrap">
            <CheckCircle2 className="w-3 h-3 text-emerald-600 dark:text-emerald-400 shrink-0" />
            Verified Microsoft
          </span>
        );
        subtitle = subtitle || 'Microsoft Windows Core';
        break;

      case 'Verified_ThirdParty':
        badge = (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-blue-50 dark:bg-cyan-500/10 text-blue-700 dark:text-cyan-400 border border-blue-300 dark:border-cyan-500/30 whitespace-nowrap">
            <ShieldCheck className="w-3 h-3 text-blue-600 dark:text-cyan-400 shrink-0" />
            Verified 3rd-Party
          </span>
        );
        break;

      case 'Unsigned':
      case 'Untrusted_Root':
        badge = (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-amber-50 dark:bg-amber-500/10 text-amber-700 dark:text-amber-400 border border-amber-300 dark:border-amber-500/40 whitespace-nowrap">
            <AlertTriangle className="w-3 h-3 text-amber-600 dark:text-amber-400 shrink-0" />
            Unsigned Binary
          </span>
        );
        subtitle = 'No Authenticode Signature';
        break;

      case 'File_Missing':
        badge = (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-rose-50 dark:bg-rose-500/10 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 whitespace-nowrap">
            <FileQuestion className="w-3 h-3 text-rose-600 dark:text-rose-400 shrink-0" />
            Orphaned Entry
          </span>
        );
        subtitle = 'Target File Deleted from Disk';
        break;

      case 'Tampered':
        badge = (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-rose-100 dark:bg-rose-500/20 text-rose-800 dark:text-rose-300 border border-rose-400 dark:border-rose-500 whitespace-nowrap animate-pulse">
            <Skull className="w-3 h-3 text-rose-600 shrink-0" />
            Tampered Hash
          </span>
        );
        subtitle = 'Digital Signature Digest Mismatch';
        break;

      default:
        badge = (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-medium bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border border-slate-200 dark:border-slate-700 whitespace-nowrap">
            {status}
          </span>
        );
    }

    return <div>{badge}</div>;
  };

  const getCategoryIcon = (category: string) => {
    switch (category) {
      case 'Registry':
        return <Key className="w-3.5 h-3.5 text-amber-500 shrink-0" />;
      case 'StartupFolder':
        return <FolderTree className="w-3.5 h-3.5 text-blue-500 shrink-0" />;
      case 'ScheduledTask':
        return <Calendar className="w-3.5 h-3.5 text-purple-500 shrink-0" />;
      case 'WmiConsumer':
        return <Database className="w-3.5 h-3.5 text-rose-500 shrink-0" />;
      case 'DllExtension':
        return <Cpu className="w-3.5 h-3.5 text-emerald-500 shrink-0" />;
      default:
        return <ExternalLink className="w-3.5 h-3.5 text-slate-400 shrink-0" />;
    }
  };

  return (
    <div className="space-y-3">
      {/* Top Filter Bar */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl px-3.5 py-2 flex flex-wrap items-center justify-between gap-3 shadow-xs dark:shadow-xl transition-colors duration-200">
        {/* Category Tabs */}
        <div className="flex items-center space-x-1.5 overflow-x-auto">
          <button
            onClick={() => setSelectedCategory('all')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-xl text-xs font-mono font-medium transition ${
              selectedCategory === 'all'
                ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 font-bold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <span>All</span>
            <span className="px-1.5 py-0.2 rounded-md bg-slate-100 dark:bg-slate-800 text-[10px] font-bold">
              {validItems.length}
            </span>
          </button>

          <button
            onClick={() => setSelectedCategory('Registry')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-xl text-xs font-mono font-medium transition ${
              selectedCategory === 'Registry'
                ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 font-bold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Key className="w-3.5 h-3.5 text-amber-500" />
            <span>Registry Run</span>
            <span className="px-1.5 py-0.2 rounded-md bg-slate-100 dark:bg-slate-800 text-[10px] font-bold">
              {regCount}
            </span>
          </button>

          <button
            onClick={() => setSelectedCategory('StartupFolder')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-xl text-xs font-mono font-medium transition ${
              selectedCategory === 'StartupFolder'
                ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 font-bold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <FolderTree className="w-3.5 h-3.5 text-blue-500" />
            <span>Startup Folders</span>
            <span className="px-1.5 py-0.2 rounded-md bg-slate-100 dark:bg-slate-800 text-[10px] font-bold">
              {startupCount}
            </span>
          </button>

          <button
            onClick={() => setSelectedCategory('ScheduledTask')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-xl text-xs font-mono font-medium transition ${
              selectedCategory === 'ScheduledTask'
                ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 font-bold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Calendar className="w-3.5 h-3.5 text-purple-500" />
            <span>Scheduled Tasks</span>
            <span className="px-1.5 py-0.2 rounded-md bg-slate-100 dark:bg-slate-800 text-[10px] font-bold">
              {taskCount}
            </span>
          </button>

          <button
            onClick={() => setSelectedCategory('WmiConsumer')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-xl text-xs font-mono font-medium transition ${
              selectedCategory === 'WmiConsumer'
                ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 font-bold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Database className="w-3.5 h-3.5 text-rose-500" />
            <span>WMI Subscriptions</span>
            <span className="px-1.5 py-0.2 rounded-md bg-slate-100 dark:bg-slate-800 text-[10px] font-bold">
              {wmiCount}
            </span>
          </button>

          <button
            onClick={() => setSelectedCategory('DllExtension')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-xl text-xs font-mono font-medium transition ${
              selectedCategory === 'DllExtension'
                ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 font-bold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Cpu className="w-3.5 h-3.5 text-emerald-500" />
            <span>DLLs & Services</span>
            <span className="px-1.5 py-0.2 rounded-md bg-slate-100 dark:bg-slate-800 text-[10px] font-bold">
              {dllCount}
            </span>
          </button>
        </div>

        {/* Right side: Signature Filters, Windows Tasks Toggle & Search */}
        <div className="flex items-center space-x-3">
          <div className="flex items-center space-x-1 bg-slate-50 dark:bg-slate-950 p-1 rounded-xl border border-slate-200 dark:border-slate-800 text-[11px] font-mono">
            <button
              onClick={() => setSelectedSigFilter('all')}
              className={`px-2 py-0.5 rounded-lg transition ${
                selectedSigFilter === 'all'
                  ? 'bg-white dark:bg-slate-800 font-bold text-slate-900 dark:text-slate-100 shadow-2xs'
                  : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              All Sig
            </button>
            <button
              onClick={() => setSelectedSigFilter('Verified_Microsoft')}
              className={`px-2 py-0.5 rounded-lg transition ${
                selectedSigFilter === 'Verified_Microsoft'
                  ? 'bg-emerald-50 dark:bg-emerald-500/20 font-bold text-emerald-700 dark:text-emerald-400 border border-emerald-300 dark:border-emerald-500/40'
                  : 'text-slate-500 hover:text-slate-900'
              }`}
            >
              Microsoft
            </button>
            <button
              onClick={() => setSelectedSigFilter('Verified_ThirdParty')}
              className={`px-2 py-0.5 rounded-lg transition ${
                selectedSigFilter === 'Verified_ThirdParty'
                  ? 'bg-blue-50 dark:bg-cyan-500/20 font-bold text-blue-700 dark:text-cyan-400 border border-blue-300 dark:border-cyan-500/40'
                  : 'text-slate-500 hover:text-slate-900'
              }`}
            >
              3rd-Party
            </button>
            <button
              onClick={() => setSelectedSigFilter('Unsigned')}
              className={`px-2 py-0.5 rounded-lg transition ${
                selectedSigFilter === 'Unsigned'
                  ? 'bg-amber-50 dark:bg-amber-500/20 font-bold text-amber-700 dark:text-amber-400 border border-amber-300 dark:border-amber-500/40'
                  : 'text-slate-500 hover:text-slate-900'
              }`}
            >
              Unsigned ({unsignedCount})
            </button>
            {missingCount > 0 && (
              <button
                onClick={() => setSelectedSigFilter('File_Missing')}
                className={`px-2 py-0.5 rounded-lg transition ${
                  selectedSigFilter === 'File_Missing'
                    ? 'bg-rose-50 dark:bg-rose-500/20 font-bold text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40'
                    : 'text-rose-600 hover:text-rose-800'
                }`}
              >
                Orphaned ({missingCount})
              </button>
            )}
          </div>

          {/* Search Bar */}
          <div className="relative w-48">
            <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-400" />
            <input
              type="text"
              placeholder="Search persistence..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full pl-8 pr-3 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl text-xs font-mono text-slate-800 dark:text-slate-200 placeholder-slate-400 focus:outline-none focus:border-rose-500/50"
            />
          </div>

          {/* Refresh Button */}
          <button
            onClick={onRefresh}
            disabled={isLoading}
            className="p-1.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 transition disabled:opacity-50"
            title="Force refresh persistence scan"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin text-rose-500' : ''}`} />
          </button>
        </div>
      </div>

      {/* Main Persistence Table */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl overflow-hidden shadow-xs dark:shadow-xl transition-colors duration-200">
        <div className="overflow-x-auto overflow-y-auto max-h-[calc(100vh-172px)]">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/80 sticky top-0 z-10 border-b border-slate-200 dark:border-slate-800 font-mono text-slate-600 dark:text-slate-400 font-bold">
              <tr>
                <th className="py-2.5 px-4 w-[28%]">Entry Name & Type</th>
                <th className="py-2.5 px-4 w-[24%]">Digital Signature</th>
                <th className="py-2.5 px-4 w-[28%]">Forensic Inspection</th>
                <th className="py-2.5 px-4 w-[10%]">SHA-256</th>
                <th className="py-2.5 px-4 text-right w-[10%]">Remediation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60 font-mono">
              {isLoading && validItems.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-16 text-center">
                    <div className="flex flex-col items-center justify-center space-y-3">
                      <div className="w-7 h-7 border-2 border-rose-500 border-t-transparent rounded-full animate-spin" />
                      <div className="text-xs font-mono font-medium text-slate-700 dark:text-slate-200">
                        Auditing Host Persistence Mechanisms...
                      </div>
                      <div className="text-[11px] text-slate-400 font-mono">
                        Querying Registry Run keys, Startup folders, Scheduled tasks & WMI consumers
                      </div>
                    </div>
                  </td>
                </tr>
              ) : filteredItems.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-12 text-center text-xs text-slate-400 font-mono">
                    No persistence entries found matching the active filters.
                  </td>
                </tr>
              ) : (
                filteredItems.map((item) => (
                  <tr
                    key={item.id}
                    className={`hover:bg-slate-50 dark:hover:bg-slate-800/40 transition ${
                      item.signatureStatus === 'File_Missing'
                        ? 'bg-rose-50/30 dark:bg-rose-950/20'
                        : item.signatureStatus === 'Unsigned'
                        ? 'bg-amber-50/20 dark:bg-amber-950/10'
                        : ''
                    }`}
                  >
                    {/* 1. Name & Type */}
                    <td className="py-2 px-4">
                      <div className="flex items-center space-x-2">
                        {getCategoryIcon(item.category)}
                        <span className="font-bold text-slate-900 dark:text-slate-100 text-xs">
                          {item.name}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 mt-1">
                        <span className="uppercase font-semibold tracking-wider text-[9px] px-1.5 py-0.2 rounded bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-500">
                          {item.category}
                        </span>
                        {item.targetType && item.targetType !== 'Executable' && (
                          <span className="uppercase font-semibold tracking-wider text-[9px] px-1.5 py-0.2 rounded bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-400">
                            {item.targetType}
                          </span>
                        )}
                        {item.referencedDllPath && (
                          <span
                            className={`text-[9px] px-1.5 py-0.2 rounded font-bold ${
                              item.dllSignatureStatus === 'Verified_Microsoft' || item.dllSignatureStatus === 'Verified_ThirdParty'
                                ? 'bg-blue-50 dark:bg-cyan-500/10 text-blue-700 dark:text-cyan-400 border border-blue-200 dark:border-cyan-500/30'
                                : 'bg-amber-50 dark:bg-amber-500/10 text-amber-700 dark:text-amber-400 border border-amber-300 dark:border-amber-500/40'
                            }`}
                            title={item.referencedDllPath}
                          >
                            DLL: {item.dllSignatureStatus || 'Checked'}
                          </span>
                        )}
                        {!item.fileExists && (
                          <span className="text-[9px] text-rose-600 dark:text-rose-400 font-bold">
                            • Missing File
                          </span>
                        )}
                      </div>
                    </td>

                    {/* 2. Digital Signature / Publisher */}
                    <td className="py-2 px-4">
                      {renderSignatureCell(item.signatureStatus, item.signer)}
                      {item.verificationNotes && (
                        <div className="text-[10px] text-slate-500 dark:text-slate-400 mt-1 truncate max-w-[230px]" title={item.verificationNotes}>
                          {item.verificationNotes}
                        </div>
                      )}
                    </td>

                    {/* 3. Forensic Inspection (Clean Buttons) */}
                    <td className="py-2 px-4">
                      <div className="flex items-center space-x-1.5">
                        <button
                          onClick={() => {
                            setInspectItem(item);
                            setModalTab('command');
                          }}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-slate-200/80 dark:hover:bg-slate-700/80 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 transition text-[11px] font-medium shadow-2xs"
                          title="View binary executable path and full command line arguments"
                        >
                          <Code2 className="w-3.5 h-3.5 text-rose-500" />
                          <span>Command</span>
                        </button>

                        <button
                          onClick={() => {
                            setInspectItem(item);
                            setModalTab('location');
                          }}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-slate-200/80 dark:hover:bg-slate-700/80 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 transition text-[11px] font-medium shadow-2xs"
                          title="View exact registry hive path, task path, or folder location"
                        >
                          <MapPin className="w-3.5 h-3.5 text-blue-500" />
                          <span>Location</span>
                        </button>
                      </div>
                    </td>

                    {/* 4. SHA-256 Hash */}
                    <td className="py-2 px-4">
                      {item.sha256 ? (
                        <div className="flex items-center space-x-1.5">
                          <span className="text-[11px] text-slate-500 dark:text-slate-400 truncate w-20" title={item.sha256}>
                            {item.sha256.substring(0, 10)}...
                          </span>
                          <button
                            onClick={() => copyToClipboard(item.sha256, `hash_${item.id}`)}
                            className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition"
                            title="Copy full SHA-256 hash"
                          >
                            {copiedText === `hash_${item.id}` ? (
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

                    {/* 5. Remediation: Delete */}
                    <td className="py-2 px-4 text-right">
                      <button
                        onClick={() => handleDelete(item)}
                        disabled={actionLoadingId === item.id}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-rose-50 dark:bg-rose-500/10 hover:bg-rose-100 dark:hover:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 transition text-[11px] font-semibold shadow-2xs disabled:opacity-50"
                        title="Delete and unregister this persistence entry"
                      >
                        <Trash2 className="w-3.5 h-3.5 text-rose-600 dark:text-rose-500" />
                        <span>Delete</span>
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Popup Inspector Modal (portaled to document.body so it cleanly covers Sidebar & Header) */}
      {inspectItem && createPortal(
        <div
          onClick={() => setInspectItem(null)}
          className="fixed inset-0 z-[100] bg-slate-950/65 flex items-center justify-center p-4"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-white dark:bg-[#190d26] border border-pink-200 dark:border-pink-500/35 rounded-2xl max-w-2xl w-full max-h-[90vh] flex flex-col overflow-hidden shadow-2xl transition-colors duration-200"
          >
            {/* Modal Header */}
            <div className="px-6 py-4 border-b border-pink-100 dark:border-pink-500/20 bg-pink-50/70 dark:bg-[#13091d] flex items-center justify-between gap-3 shrink-0">
              <div className="flex items-center space-x-3 min-w-0 flex-1">
                <div className="p-2 rounded-xl bg-white dark:bg-pink-500/15 border border-pink-200 dark:border-pink-500/30 text-pink-600 dark:text-pink-400 shrink-0 shadow-sm">
                  {getCategoryIcon(inspectItem.category)}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 min-w-0">
                    <h3
                      className="text-sm font-bold text-slate-900 dark:text-pink-50 truncate"
                      title={inspectItem.name}
                    >
                      {inspectItem.name}
                    </h3>
                    <span className="uppercase text-[9px] px-2 py-0.5 rounded-full font-bold bg-pink-100 dark:bg-pink-500/20 border border-pink-200 dark:border-pink-500/35 text-pink-700 dark:text-pink-300 shrink-0">
                      {inspectItem.category}
                    </span>
                  </div>
                  <p className="text-[11px] text-pink-900/55 dark:text-pink-200/60 font-mono truncate mt-0.5">
                    Autoruns Persistence Forensic Inspection
                  </p>
                </div>
              </div>

              <button
                onClick={() => setInspectItem(null)}
                className="p-1.5 rounded-xl bg-white dark:bg-[#241236] border border-pink-200 dark:border-pink-500/30 text-slate-500 dark:text-pink-200/75 hover:text-pink-700 dark:hover:text-white hover:bg-pink-100 dark:hover:bg-pink-500/25 transition shrink-0"
                title="Close (Esc)"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Scrollable Body */}
            <div className="p-6 space-y-4 overflow-y-auto flex-1">
            {/* Modal Sub-Tabs */}
            <div className="flex items-center space-x-1.5 bg-pink-50/80 dark:bg-[#12081c] p-1 rounded-xl border border-pink-200/80 dark:border-pink-500/25 text-xs font-mono">
              <button
                onClick={() => setModalTab('command')}
                className={`flex-1 py-1.5 px-3 rounded-lg font-semibold transition flex items-center justify-center space-x-1.5 ${
                  modalTab === 'command'
                    ? 'bg-white dark:bg-[#261338] text-pink-700 dark:text-pink-200 shadow-sm border border-pink-200/80 dark:border-pink-500/35'
                    : 'text-slate-600 dark:text-pink-200/65 hover:text-pink-700 dark:hover:text-pink-100'
                }`}
              >
                <Code2 className="w-3.5 h-3.5 text-pink-600 dark:text-pink-400 shrink-0" />
                <span className="truncate">Target &amp; Command</span>
              </button>

              <button
                onClick={() => {
                  setModalTab('verify');
                  runItemVerify(inspectItem.referencedDllPath || inspectItem.targetPath);
                }}
                className={`flex-1 py-1.5 px-3 rounded-lg font-semibold transition flex items-center justify-center space-x-1.5 ${
                  modalTab === 'verify'
                    ? 'bg-white dark:bg-[#261338] text-pink-700 dark:text-pink-200 shadow-sm border border-pink-200/80 dark:border-pink-500/35'
                    : 'text-slate-600 dark:text-pink-200/65 hover:text-pink-700 dark:hover:text-pink-100'
                }`}
              >
                <Shield className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                <span className="truncate">Verify DLL / Sig</span>
              </button>

              <button
                onClick={() => setModalTab('location')}
                className={`flex-1 py-1.5 px-3 rounded-lg font-semibold transition flex items-center justify-center space-x-1.5 ${
                  modalTab === 'location'
                    ? 'bg-white dark:bg-[#261338] text-pink-700 dark:text-pink-200 shadow-sm border border-pink-200/80 dark:border-pink-500/35'
                    : 'text-slate-600 dark:text-pink-200/65 hover:text-pink-700 dark:hover:text-pink-100'
                }`}
              >
                <MapPin className="w-3.5 h-3.5 text-blue-500 shrink-0" />
                <span className="truncate">Persistence Location</span>
              </button>
            </div>

            {/* Modal Tab Content */}
            {modalTab === 'command' ? (
              <div className="space-y-3 font-mono text-xs">
                {/* Target Executable */}
                <div>
                  <div className="flex items-center justify-between text-slate-500 dark:text-slate-400 text-[11px] mb-1">
                    <span className="font-semibold uppercase tracking-wider">Target Executable Path</span>
                    {inspectItem.fileExists ? (
                      <span className="text-emerald-600 dark:text-emerald-400 font-bold flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3" /> File Present on Disk
                      </span>
                    ) : (
                      <span className="text-rose-600 dark:text-rose-400 font-bold flex items-center gap-1">
                        <FileQuestion className="w-3 h-3" /> Orphaned (File Missing)
                      </span>
                    )}
                  </div>
                  <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200 break-all select-all">
                    {inspectItem.targetPath || 'System Managed / Direct Invocation'}
                  </div>
                </div>

                {/* Referenced DLL / Payload (if any) */}
                {inspectItem.referencedDllPath && (
                  <div>
                    <div className="flex items-center justify-between text-slate-500 dark:text-slate-400 text-[11px] mb-1">
                      <span className="font-semibold uppercase tracking-wider">Referenced DLL / Hosted Payload</span>
                      {renderSignatureCell(inspectItem.dllSignatureStatus || 'Unsigned', inspectItem.dllSigner || '')}
                    </div>
                    <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200 break-all select-all">
                      {inspectItem.referencedDllPath}
                    </div>
                  </div>
                )}

                {/* Execution Command */}
                <div>
                  <div className="flex items-center justify-between text-slate-500 dark:text-slate-400 text-[11px] mb-1">
                    <span className="font-semibold uppercase tracking-wider">Full Launch Command & Arguments</span>
                    <button
                      onClick={() => copyToClipboard(inspectItem.command, 'modal_cmd')}
                      className="text-rose-600 dark:text-rose-400 hover:underline flex items-center gap-1 text-[10px]"
                    >
                      {copiedText === 'modal_cmd' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedText === 'modal_cmd' ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200 break-all font-mono select-all">
                    {inspectItem.command}
                  </div>
                </div>

                {/* SHA-256 */}
                {inspectItem.sha256 && (
                  <div>
                    <div className="flex items-center justify-between text-slate-500 dark:text-slate-400 text-[11px] mb-1">
                      <span className="font-semibold uppercase tracking-wider">SHA-256 Hash</span>
                      <button
                        onClick={() => copyToClipboard(inspectItem.sha256, 'modal_hash')}
                        className="text-rose-600 dark:text-rose-400 hover:underline flex items-center gap-1 text-[10px]"
                      >
                        {copiedText === 'modal_hash' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                        <span>{copiedText === 'modal_hash' ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                    <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200 break-all select-all text-[11px]">
                      {inspectItem.sha256}
                    </div>
                  </div>
                )}
              </div>
            ) : modalTab === 'verify' ? (
              <div className="space-y-3 font-mono text-xs max-h-[60vh] overflow-y-auto pr-1">
                {inspectItem.referencedDllPath && inspectItem.referencedDllPath !== inspectItem.targetPath && (
                  <div className="flex items-center space-x-2 text-[11px]">
                    <button
                      onClick={() => runItemVerify(inspectItem.referencedDllPath!)}
                      className={`px-2.5 py-1 rounded-lg border transition ${
                        verifyTargetPath === inspectItem.referencedDllPath
                          ? 'bg-emerald-50 dark:bg-emerald-500/20 text-emerald-700 dark:text-emerald-300 border-emerald-300 dark:border-emerald-500/40 font-bold'
                          : 'bg-slate-50 dark:bg-slate-950 text-slate-500 border-slate-200 dark:border-slate-800'
                      }`}
                    >
                      Verify Hosted DLL
                    </button>
                    <button
                      onClick={() => runItemVerify(inspectItem.targetPath)}
                      className={`px-2.5 py-1 rounded-lg border transition ${
                        verifyTargetPath === inspectItem.targetPath
                          ? 'bg-emerald-50 dark:bg-emerald-500/20 text-emerald-700 dark:text-emerald-300 border-emerald-300 dark:border-emerald-500/40 font-bold'
                          : 'bg-slate-50 dark:bg-slate-950 text-slate-500 border-slate-200 dark:border-slate-800'
                      }`}
                    >
                      Verify Host Binary
                    </button>
                  </div>
                )}

                <VerificationDetailsPanel
                  result={verifyResult}
                  loading={verifyLoading}
                  renderSignatureCell={renderSignatureCell}
                  onCopy={(text, lbl) => copyToClipboard(text, lbl)}
                  copiedText={copiedText}
                />
              </div>
            ) : (
              <div className="space-y-3 font-mono text-xs">
                {/* Persistence Mechanism */}
                <div>
                  <span className="block text-slate-500 dark:text-slate-400 text-[11px] uppercase tracking-wider font-semibold mb-1">
                    Persistence Mechanism
                  </span>
                  <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200">
                    {inspectItem.category === 'Registry' && 'Windows Registry Run / Startup Key'}
                    {inspectItem.category === 'StartupFolder' && 'Windows Startup Directory Auto-Launch'}
                    {inspectItem.category === 'ScheduledTask' && 'Windows Task Scheduler Background Service'}
                    {inspectItem.category === 'WmiConsumer' && 'WMI Event Consumer (WMI Subscription Persistence)'}
                    {inspectItem.category === 'DllExtension' && `DLL Extension / Service / Hook (${inspectItem.targetType || 'DLL'})`}
                  </div>
                </div>

                {/* Exact Location String */}
                <div>
                  <div className="flex items-center justify-between text-slate-500 dark:text-slate-400 text-[11px] mb-1">
                    <span className="font-semibold uppercase tracking-wider">Exact Registry Key / Task Path</span>
                    <button
                      onClick={() => copyToClipboard(inspectItem.location, 'modal_loc')}
                      className="text-blue-600 dark:text-blue-400 hover:underline flex items-center gap-1 text-[10px]"
                    >
                      {copiedText === 'modal_loc' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedText === 'modal_loc' ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200 break-all select-all">
                    {inspectItem.location}
                  </div>
                </div>

                {/* Entry Value Name */}
                <div>
                  <span className="block text-slate-500 dark:text-slate-400 text-[11px] uppercase tracking-wider font-semibold mb-1">
                    Registered Value / Task Identifier
                  </span>
                  <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200">
                    {inspectItem.name}
                  </div>
                </div>
              </div>
            )}

            </div>

            {/* Modal Footer */}
            <div className="px-6 py-3.5 border-t border-pink-100 dark:border-pink-500/20 bg-pink-50/50 dark:bg-[#13091d] flex items-center justify-between shrink-0">
              <button
                onClick={() => handleDelete(inspectItem)}
                disabled={actionLoadingId === inspectItem.id}
                className="flex items-center space-x-1.5 px-3.5 py-2 rounded-xl bg-gradient-to-r from-pink-600 to-rose-600 hover:from-pink-500 hover:to-rose-500 text-white font-semibold text-xs shadow-sm transition disabled:opacity-50"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Delete Entry</span>
              </button>

              <button
                onClick={() => setInspectItem(null)}
                className="px-4 py-2 rounded-xl bg-white dark:bg-[#241236] hover:bg-pink-100 dark:hover:bg-pink-500/20 text-slate-700 dark:text-pink-100 border border-pink-200 dark:border-pink-500/30 font-semibold text-xs transition"
              >
                Close
              </button>
            </div>
          </div>
        </div>,
        document.body
      )}
    </div>
  );
};

interface VerificationDetailsPanelProps {
  result: DetailedFileVerification | null;
  loading: boolean;
  renderSignatureCell: (status: string, signer: string) => React.ReactNode;
  onCopy: (text: string, label: string) => void;
  copiedText: string | null;
}

const VerificationDetailsPanel: React.FC<VerificationDetailsPanelProps> = ({
  result,
  loading,
  renderSignatureCell,
  onCopy,
  copiedText
}) => {
  if (loading) {
    return (
      <div className="py-8 flex flex-col items-center justify-center space-y-2 text-xs text-slate-500">
        <div className="w-6 h-6 border-2 border-emerald-500 border-t-transparent rounded-full animate-spin" />
        <span>Running WinVerifyTrust, PE header &amp; running-module inspection...</span>
      </div>
    );
  }

  if (!result) {
    return (
      <div className="py-6 text-center text-xs text-slate-400">
        Enter a DLL or executable path and click Verify to inspect its digital signature and PE metadata.
      </div>
    );
  }

  return (
    <div className="space-y-3 text-xs font-mono">
      <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
        <div>
          <div className="text-[10px] text-slate-400 uppercase">Trust Verdict</div>
          <div className="mt-1">{renderSignatureCell(result.status, result.signer)}</div>
        </div>
        <div className="text-right">
          <div className="text-[10px] text-slate-400 uppercase">PE Binary Type</div>
          <div className="font-bold text-slate-800 dark:text-slate-200 mt-1">
            {result.peType} ({result.architecture})
          </div>
        </div>
      </div>

      {result.riskFlags.length > 0 && (
        <div className="p-2.5 rounded-xl bg-amber-50 dark:bg-amber-950/30 border border-amber-300 dark:border-amber-500/40 space-y-1">
          <div className="font-bold text-amber-800 dark:text-amber-300 text-[11px]">Security &amp; Hijack Risk Flags</div>
          {result.riskFlags.map((flag, i) => (
            <div key={i} className="text-[11px] text-amber-700 dark:text-amber-200">
              • {flag}
            </div>
          ))}
        </div>
      )}

      <div className="grid grid-cols-2 gap-2 text-[11px]">
        <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
          <span className="block text-slate-400 text-[10px] uppercase">Signer / Publisher</span>
          <span className="text-slate-800 dark:text-slate-200 font-semibold break-all">{result.signer || 'None'}</span>
        </div>
        <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
          <span className="block text-slate-400 text-[10px] uppercase">Company / Description</span>
          <span className="text-slate-800 dark:text-slate-200 break-all">
            {result.companyName || result.fileDescription || 'N/A'}
          </span>
        </div>
      </div>

      {result.sha256 && (
        <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-[10px] text-slate-400 uppercase mb-1">
            <span>SHA-256 Digest</span>
            <button
              onClick={() => onCopy(result.sha256, 'verify_sha')}
              className="text-emerald-600 dark:text-emerald-400 hover:underline flex items-center gap-1"
            >
              {copiedText === 'verify_sha' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
              <span>{copiedText === 'verify_sha' ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
          <div className="text-[11px] text-slate-700 dark:text-slate-300 break-all select-all">{result.sha256}</div>
        </div>
      )}

      {result.certSubject && (
        <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-[11px] space-y-1">
          <div className="text-[10px] text-slate-400 uppercase">Certificate Details</div>
          <div className="break-all text-slate-700 dark:text-slate-300">Subject: {result.certSubject}</div>
          {result.certIssuer && <div className="break-all text-slate-500">Issuer: {result.certIssuer}</div>}
          {result.certThumbprint && <div className="break-all text-slate-500">Thumbprint: {result.certThumbprint}</div>}
        </div>
      )}

      {result.loadedByProcesses.length > 0 && (
        <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-[11px]">
          <div className="text-[10px] text-slate-400 uppercase mb-1">
            Currently Loaded In Running Processes ({result.loadedByProcesses.length})
          </div>
          <div className="flex flex-wrap gap-1">
            {result.loadedByProcesses.map((proc, idx) => (
              <span key={idx} className="px-2 py-0.5 rounded bg-slate-200/70 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                {proc}
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
