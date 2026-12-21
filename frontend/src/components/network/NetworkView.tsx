import React, { useState, useEffect } from 'react';
import {
  Radio,
  Search,
  ShieldBan,
  ShieldAlert,
  Trash2,
  Lock,
  Globe,
  Activity,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Binary
} from 'lucide-react';
import type { SocketConnection, FirewallRule, DnsQueryItem } from '../../types';
import { api } from '../../services/api';

interface NetworkViewProps {
  connections: SocketConnection[];
  rules: FirewallRule[];
  onRefresh: () => void;
}

type SocketStateFilter = 'all' | 'established' | 'listening' | 'suspicious';
type DnsThreatFilter = 'all' | 'threats' | 'safe';

export const NetworkView: React.FC<NetworkViewProps> = ({
  connections,
  rules,
  onRefresh
}) => {
  const [activeTab, setActiveTab] = useState<'sockets' | 'dns' | 'rules'>('sockets');
  const [stateFilter, setStateFilter] = useState<SocketStateFilter>('all');
  const [dnsFilter, setDnsFilter] = useState<DnsThreatFilter>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [dnsSearchTerm, setDnsSearchTerm] = useState('');
  const [actionLoading, setActionLoading] = useState(false);

  // DNS Cache Telemetry State
  const [dnsQueries, setDnsQueries] = useState<DnsQueryItem[]>([]);
  const [isDnsLoading, setIsDnsLoading] = useState(false);

  const loadDnsCache = async () => {
    try {
      setIsDnsLoading(true);
      const data = await api.getDnsCache();
      setDnsQueries(data);
    } catch (err) {
      console.error('Failed to load DNS cache:', err);
    } finally {
      setIsDnsLoading(false);
    }
  };

  useEffect(() => {
    loadDnsCache();
    const interval = setInterval(loadDnsCache, 6000);
    return () => clearInterval(interval);
  }, []);

  const establishedCount = connections.filter((c) => c.state === 'ESTABLISHED').length;
  const listeningCount = connections.filter((c) => c.state === 'LISTENING').length;
  const suspiciousCount = connections.filter((c) => c.isSuspicious).length;

  const dnsThreatCount = dnsQueries.filter((d) => d.threatAssessment !== 'Safe').length;
  const dnsSafeCount = dnsQueries.length - dnsThreatCount;

  const filteredConnections = connections.filter((c) => {
    const matchesSearch =
      c.processName.toLowerCase().includes(searchTerm.toLowerCase()) ||
      c.pid.toString().includes(searchTerm) ||
      c.localEndpoint.includes(searchTerm) ||
      c.remoteEndpoint.includes(searchTerm) ||
      c.state.toLowerCase().includes(searchTerm.toLowerCase()) ||
      (c.executablePath && c.executablePath.toLowerCase().includes(searchTerm.toLowerCase()));

    if (!matchesSearch) return false;

    if (stateFilter === 'established') return c.state === 'ESTABLISHED';
    if (stateFilter === 'listening') return c.state === 'LISTENING';
    if (stateFilter === 'suspicious') return c.isSuspicious;
    return true;
  });

  const filteredDnsQueries = dnsQueries.filter((d) => {
    const matchesSearch =
      d.domain.toLowerCase().includes(dnsSearchTerm.toLowerCase()) ||
      d.recordType.toLowerCase().includes(dnsSearchTerm.toLowerCase()) ||
      d.threatAssessment.toLowerCase().includes(dnsSearchTerm.toLowerCase()) ||
      d.threatCategory.toLowerCase().includes(dnsSearchTerm.toLowerCase());

    if (!matchesSearch) return false;

    if (dnsFilter === 'threats') return d.threatAssessment !== 'Safe';
    if (dnsFilter === 'safe') return d.threatAssessment === 'Safe';
    return true;
  });

  const handleBlockIp = async (remoteEndpoint: string) => {
    const lastColon = remoteEndpoint.lastIndexOf(':');
    let ip = lastColon > -1 ? remoteEndpoint.substring(0, lastColon) : remoteEndpoint;
    ip = ip.replace(/^\[|\]$/g, '').trim();

    if (!ip || ip === '*' || ip === '0.0.0.0' || ip === '127.0.0.1' || ip === '::1' || ip.startsWith('fe80::')) {
      alert('Cannot block wildcard or local loopback IP.');
      return;
    }

    if (!window.confirm(`Are you sure you want to block remote IP ${ip} via Windows Advanced Firewall?`)) return;

    try {
      setActionLoading(true);
      await api.blockTarget('IP', ip);
      alert(`Remote IP ${ip} blocked in Windows Firewall.`);
      onRefresh();
    } catch (err: any) {
      alert(err?.response?.data?.message || 'Failed to block IP');
    } finally {
      setActionLoading(false);
    }
  };

  const handleBlockApp = async (processName: string, pid: number, exePath?: string) => {
    if (pid <= 4 || processName.toLowerCase() === 'system' || processName.toLowerCase() === 'registry') {
      alert(`Cannot block '${processName}' (PID ${pid}): Protected Core Windows OS kernel.`);
      return;
    }

    const targetPath = exePath && exePath !== 'System' ? exePath : `C:\\Windows\\System32\\${processName}.exe`;
    if (!window.confirm(`Block application '${processName}' from network traffic?\n\nBinary Path: ${targetPath}`)) {
      return;
    }

    try {
      setActionLoading(true);
      await api.blockTarget('Executable', targetPath);
      alert(`Application '${processName}' blocked via Windows Advanced Firewall.`);
      onRefresh();
    } catch (err: any) {
      alert(err?.response?.data?.message || 'Failed to block application');
    } finally {
      setActionLoading(false);
    }
  };

  const handleDeleteRule = async (ruleId: string, ruleName: string) => {
    if (!window.confirm(`Remove firewall rule '${ruleName}' and unblock target?`)) return;
    try {
      setActionLoading(true);
      await api.deleteFirewallRule(ruleId);
      onRefresh();
    } catch (err: any) {
      alert(err?.response?.data?.message || 'Failed to delete rule');
    } finally {
      setActionLoading(false);
    }
  };

  return (
    <div className="space-y-3">
      {/* Sub-tab Navigation & Filters Bar */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl px-3.5 py-2 flex flex-wrap items-center justify-between gap-3 shadow-xs dark:shadow-xl transition-colors duration-200">
        <div className="flex items-center space-x-2">
          <button
            onClick={() => setActiveTab('sockets')}
            className={`flex items-center space-x-2 px-3 py-1.5 rounded-xl text-xs font-mono font-medium transition ${
              activeTab === 'sockets'
                ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 font-bold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Radio className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
            <span>Live Socket Table (TCPView)</span>
            <span className="ml-1 px-1.5 py-0.2 rounded-md bg-slate-100 dark:bg-slate-800 text-[10px] text-slate-700 dark:text-slate-300 font-bold">
              {connections.length}
            </span>
          </button>

          <button
            onClick={() => setActiveTab('dns')}
            className={`flex items-center space-x-2 px-3 py-1.5 rounded-xl text-xs font-mono font-medium transition ${
              activeTab === 'dns'
                ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 font-bold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Globe className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400" />
            <span>DNS Telemetry & DGA Detector</span>
            <span className="ml-1 px-1.5 py-0.2 rounded-md bg-slate-100 dark:bg-slate-800 text-[10px] text-slate-700 dark:text-slate-300 font-bold">
              {dnsQueries.length}
            </span>
          </button>

          <button
            onClick={() => setActiveTab('rules')}
            className={`flex items-center space-x-2 px-3 py-1.5 rounded-xl text-xs font-mono font-medium transition ${
              activeTab === 'rules'
                ? 'bg-rose-50 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 font-bold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <ShieldBan className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />
            <span>Firewall Rules</span>
            <span className="ml-1 px-1.5 py-0.2 rounded-md bg-slate-100 dark:bg-slate-800 text-[10px] text-slate-700 dark:text-slate-300 font-bold">
              {rules.length}
            </span>
          </button>
        </div>

        {/* Tab-Specific Control Area */}
        {activeTab === 'sockets' && (
          <div className="flex items-center space-x-3">
            <div className="flex items-center space-x-1 bg-slate-50 dark:bg-slate-950 p-1 rounded-xl border border-slate-200 dark:border-slate-800 text-[11px] font-mono">
              <button
                onClick={() => setStateFilter('all')}
                className={`px-2.5 py-1 rounded-lg transition ${
                  stateFilter === 'all'
                    ? 'bg-white dark:bg-slate-800 font-bold text-slate-900 dark:text-slate-100 shadow-2xs'
                    : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                All ({connections.length})
              </button>
              <button
                onClick={() => setStateFilter('established')}
                className={`px-2.5 py-1 rounded-lg transition ${
                  stateFilter === 'established'
                    ? 'bg-emerald-50 dark:bg-emerald-500/20 font-bold text-emerald-700 dark:text-emerald-400 border border-emerald-300 dark:border-emerald-500/40 shadow-2xs'
                    : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Established ({establishedCount})
              </button>
              <button
                onClick={() => setStateFilter('listening')}
                className={`px-2.5 py-1 rounded-lg transition ${
                  stateFilter === 'listening'
                    ? 'bg-blue-50 dark:bg-cyan-500/20 font-bold text-blue-700 dark:text-cyan-400 border border-blue-300 dark:border-cyan-500/40 shadow-2xs'
                    : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Listening ({listeningCount})
              </button>
              {suspiciousCount > 0 && (
                <button
                  onClick={() => setStateFilter('suspicious')}
                  className={`px-2.5 py-1 rounded-lg transition ${
                    stateFilter === 'suspicious'
                      ? 'bg-rose-50 dark:bg-rose-500/20 font-bold text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 shadow-2xs'
                      : 'text-rose-600 hover:text-rose-800 font-semibold'
                  }`}
                >
                  Suspicious ({suspiciousCount})
                </button>
              )}
            </div>

            <div className="relative w-56">
              <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-400" />
              <input
                type="text"
                placeholder="Filter sockets / IPs..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="w-full pl-8 pr-3 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl text-xs font-mono text-slate-800 dark:text-slate-200 placeholder-slate-400 focus:outline-none focus:border-rose-500/50"
              />
            </div>
          </div>
        )}

        {activeTab === 'dns' && (
          <div className="flex items-center space-x-3">
            <div className="flex items-center space-x-1 bg-slate-50 dark:bg-slate-950 p-1 rounded-xl border border-slate-200 dark:border-slate-800 text-[11px] font-mono">
              <button
                onClick={() => setDnsFilter('all')}
                className={`px-2.5 py-1 rounded-lg transition ${
                  dnsFilter === 'all'
                    ? 'bg-white dark:bg-slate-800 font-bold text-slate-900 dark:text-slate-100 shadow-2xs'
                    : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                All Domains ({dnsQueries.length})
              </button>
              <button
                onClick={() => setDnsFilter('safe')}
                className={`px-2.5 py-1 rounded-lg transition ${
                  dnsFilter === 'safe'
                    ? 'bg-emerald-50 dark:bg-emerald-500/20 font-bold text-emerald-700 dark:text-emerald-400 border border-emerald-300 dark:border-emerald-500/40 shadow-2xs'
                    : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Safe ({dnsSafeCount})
              </button>
              <button
                onClick={() => setDnsFilter('threats')}
                className={`px-2.5 py-1 rounded-lg transition ${
                  dnsFilter === 'threats'
                    ? 'bg-rose-50 dark:bg-rose-500/20 font-bold text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 shadow-2xs'
                    : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Suspicious / DGA ({dnsThreatCount})
              </button>
            </div>

            <div className="relative w-56">
              <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-400" />
              <input
                type="text"
                placeholder="Search domain / DGA..."
                value={dnsSearchTerm}
                onChange={(e) => setDnsSearchTerm(e.target.value)}
                className="w-full pl-8 pr-3 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl text-xs font-mono text-slate-800 dark:text-slate-200 placeholder-slate-400 focus:outline-none focus:border-rose-500/50"
              />
            </div>

            <button
              onClick={loadDnsCache}
              disabled={isDnsLoading}
              className="p-1.5 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-300 transition"
              title="Refresh DNS Cache"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isDnsLoading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        )}
      </div>

      {/* View Content */}
      {activeTab === 'sockets' && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl overflow-hidden shadow-xs dark:shadow-xl transition-colors duration-200">
          <div className="overflow-x-auto overflow-y-auto max-h-[calc(100vh-172px)]">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/80 sticky top-0 z-10 border-b border-slate-200 dark:border-slate-800 font-mono text-slate-600 dark:text-slate-400 font-bold">
                <tr>
                  <th className="py-2.5 px-4">Protocol</th>
                  <th className="py-2.5 px-4">Process / PID</th>
                  <th className="py-2.5 px-4">Local Endpoint</th>
                  <th className="py-2.5 px-4">Remote Endpoint</th>
                  <th className="py-2.5 px-4">State</th>
                  <th className="py-2.5 px-4 text-right">Firewall Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60 font-mono">
                {filteredConnections.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-12 text-center text-xs text-slate-400 font-mono">
                      No socket connections matching the selected filter.
                    </td>
                  </tr>
                ) : (
                  filteredConnections.map((c, idx) => {
                    const isRemote =
                      c.remoteEndpoint !== '*:*' &&
                      !c.remoteEndpoint.startsWith('127.0.0.1') &&
                      !c.remoteEndpoint.startsWith('0.0.0.0') &&
                      !c.remoteEndpoint.startsWith('[::1]') &&
                      !c.remoteEndpoint.startsWith('[::]');
                    const isProtected = c.pid <= 4 || c.processName.toLowerCase() === 'system' || c.processName.toLowerCase() === 'registry';

                    return (
                      <tr
                        key={idx}
                        className={`hover:bg-slate-50 dark:hover:bg-slate-800/40 transition ${
                          c.isSuspicious ? 'bg-rose-50/60 dark:bg-rose-950/20' : ''
                        }`}
                      >
                        <td className="py-1.5 px-4 font-semibold">
                          <span
                            className={`px-2 py-0.5 rounded-md text-[10px] font-bold ${
                              c.protocol === 'TCP'
                                ? 'bg-blue-50 dark:bg-cyan-500/10 text-blue-700 dark:text-cyan-400 border border-blue-200 dark:border-cyan-500/20'
                                : 'bg-purple-50 dark:bg-violet-500/10 text-purple-700 dark:text-violet-400 border border-purple-200 dark:border-violet-500/20'
                            }`}
                          >
                            {c.protocol}{c.addressFamily === 'IPv6' ? ' v6' : ''}
                          </span>
                        </td>

                        <td className="py-1.5 px-4">
                          <div className="font-bold text-slate-800 dark:text-slate-200 flex items-center space-x-1.5">
                            <span>{c.processName}</span>
                            <span className="text-[10px] text-slate-400 font-normal">({c.pid})</span>
                            {c.isSuspicious && (
                              <span className="px-1.5 py-0.2 rounded text-[9px] font-bold bg-rose-100 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-200 dark:border-rose-500/30">
                                Suspicious
                              </span>
                            )}
                          </div>
                          {c.executablePath && (
                            <div className="text-[10px] text-slate-400 truncate max-w-xs" title={c.executablePath}>
                              {c.executablePath}
                            </div>
                          )}
                        </td>

                        <td className="py-1.5 px-4 text-slate-700 dark:text-slate-300">{c.localEndpoint}</td>

                        <td className="py-1.5 px-4 text-slate-700 dark:text-slate-300 font-semibold">{c.remoteEndpoint}</td>

                        <td className="py-1.5 px-4">
                          <span
                            className={`px-2 py-0.5 rounded-md text-[10px] font-bold ${
                              c.state === 'ESTABLISHED'
                                ? 'bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-500/20'
                                : c.state === 'LISTENING'
                                ? 'bg-blue-50 dark:bg-cyan-500/10 text-blue-700 dark:text-cyan-400 border border-blue-200 dark:border-cyan-500/20'
                                : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400'
                            }`}
                          >
                            {c.state}
                          </span>
                        </td>

                        <td className="py-1.5 px-4 text-right">
                          <div className="flex items-center justify-end space-x-1.5">
                            {isRemote && (
                              <button
                                onClick={() => handleBlockIp(c.remoteEndpoint)}
                                disabled={actionLoading}
                                className="px-2 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-rose-50 dark:hover:bg-rose-950/40 text-slate-700 dark:text-slate-300 hover:text-rose-700 dark:hover:text-rose-400 border border-slate-200 dark:border-slate-700 hover:border-rose-300 dark:hover:border-rose-600 transition text-[10px] font-semibold flex items-center space-x-1"
                                title={`Block remote IP in Windows Firewall`}
                              >
                                <ShieldBan className="w-3 h-3 text-rose-500" />
                                <span>Block IP</span>
                              </button>
                            )}

                            <button
                              onClick={() => handleBlockApp(c.processName, c.pid, c.executablePath)}
                              disabled={actionLoading || isProtected}
                              className={`px-2 py-1 rounded-lg border transition text-[10px] font-semibold flex items-center space-x-1 ${
                                isProtected
                                  ? 'bg-slate-100 dark:bg-slate-800/40 text-slate-400 border-slate-200 dark:border-slate-800 cursor-not-allowed'
                                  : 'bg-slate-100 dark:bg-slate-800 hover:bg-amber-50 dark:hover:bg-amber-950/40 text-slate-700 dark:text-slate-300 hover:text-amber-700 dark:hover:text-amber-400 border-slate-200 dark:border-slate-700 hover:border-amber-300 dark:hover:border-amber-600'
                              }`}
                              title={isProtected ? 'Core system process cannot be blocked' : 'Block application in Windows Firewall'}
                            >
                              {isProtected ? (
                                <Lock className="w-3 h-3 text-slate-400" />
                              ) : (
                                <ShieldAlert className="w-3 h-3 text-slate-500" />
                              )}
                              <span>{isProtected ? 'Protected' : 'Block App'}</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tab 2: Live DNS Telemetry & DGA Detector */}
      {activeTab === 'dns' && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl overflow-hidden shadow-xs dark:shadow-xl transition-colors duration-200">
          <div className="p-4 border-b border-slate-100 dark:border-slate-800 flex items-center justify-between">
            <div className="flex items-center space-x-2">
              <Globe className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
              <div>
                <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-900 dark:text-slate-100">
                  Windows DNS Client Resolver Cache &amp; DGA Telemetry
                </h3>
                <p className="text-[11px] text-slate-400 font-mono">
                  OS DNS cache via dnsapi.dll!DnsGetCacheDataTable with Shannon entropy scoring (browser DoH/DoT queries bypass OS cache).
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2 text-xs font-mono">
              <span className="px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                Total Cached: <span className="font-bold">{dnsQueries.length}</span>
              </span>
              <span className="px-2.5 py-1 rounded-lg bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-500/20">
                Safe: <span className="font-bold">{dnsSafeCount}</span>
              </span>
              {dnsThreatCount > 0 && (
                <span className="px-2.5 py-1 rounded-lg bg-rose-50 dark:bg-rose-500/10 text-rose-700 dark:text-rose-400 border border-rose-200 dark:border-rose-500/20 font-bold">
                  Flags: {dnsThreatCount}
                </span>
              )}
            </div>
          </div>

          <div className="overflow-x-auto overflow-y-auto max-h-[calc(100vh-230px)]">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/80 sticky top-0 z-10 border-b border-slate-200 dark:border-slate-800 font-mono text-slate-600 dark:text-slate-400 font-bold">
                <tr>
                  <th className="py-2.5 px-4">Domain Name</th>
                  <th className="py-2.5 px-4">Record Type</th>
                  <th className="py-2.5 px-4">Threat Assessment</th>
                  <th className="py-2.5 px-4">Entropy Score</th>
                  <th className="py-2.5 px-4">Category Details</th>
                  <th className="py-2.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60 font-mono">
                {filteredDnsQueries.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-12 text-center text-xs text-slate-400 font-mono">
                      No DNS cache entries found.
                    </td>
                  </tr>
                ) : (
                  filteredDnsQueries.map((item, idx) => {
                    const isThreat = item.threatAssessment !== 'Safe';
                    return (
                      <tr
                        key={idx}
                        className={`hover:bg-slate-50 dark:hover:bg-slate-800/40 transition ${
                          isThreat ? 'bg-rose-50/60 dark:bg-rose-950/20' : ''
                        }`}
                      >
                        <td className="py-2 px-4 font-bold text-slate-800 dark:text-slate-200">
                          <div className="flex items-center space-x-2">
                            <Globe className={`w-3.5 h-3.5 ${isThreat ? 'text-rose-500' : 'text-slate-400'}`} />
                            <span className="truncate max-w-sm" title={item.domain}>{item.domain}</span>
                          </div>
                        </td>

                        <td className="py-2 px-4">
                          <span className="px-2 py-0.5 rounded-md text-[10px] font-bold bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700">
                            {item.recordType}
                          </span>
                        </td>

                        <td className="py-2 px-4">
                          <span
                            className={`px-2 py-0.5 rounded-md text-[10px] font-bold ${
                              item.threatAssessment === 'Safe'
                                ? 'bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-500/20'
                                : item.threatAssessment === 'High_Entropy_DGA'
                                ? 'bg-rose-100 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40'
                                : 'bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400 border border-amber-300 dark:border-amber-500/40'
                            }`}
                          >
                            {item.threatAssessment === 'Safe' ? '✓ SAFE' : item.threatAssessment}
                          </span>
                        </td>

                        <td className="py-2 px-4 text-slate-700 dark:text-slate-300">
                          <span className={`font-semibold ${item.entropyScore >= 3.65 ? 'text-amber-600 dark:text-amber-400' : ''}`}>
                            {item.entropyScore.toFixed(2)} bits/char
                          </span>
                        </td>

                        <td className="py-2 px-4 text-slate-600 dark:text-slate-400 text-[11px]">
                          {item.threatCategory}
                        </td>

                        <td className="py-2 px-4 text-right">
                          <span
                            className="px-2 py-1 rounded-lg bg-slate-100 dark:bg-slate-800/60 text-slate-400 dark:text-slate-500 border border-slate-200 dark:border-slate-800 text-[10px] font-semibold inline-flex items-center space-x-1 cursor-help"
                            title="Windows Firewall IP rules require IPv4/IPv6 addresses rather than domain names. Block resolved peer IPs from the Live Socket Table tab."
                          >
                            <ShieldBan className="w-3 h-3 text-slate-400" />
                            <span>IP Rule Only</span>
                          </span>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tab 3: Active Firewall Rules */}
      {activeTab === 'rules' && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl overflow-hidden shadow-xs dark:shadow-xl p-5 transition-colors duration-200">
          <div className="flex items-center justify-between mb-4 pb-2 border-b border-slate-100 dark:border-slate-800">
            <div>
              <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                <ShieldBan className="w-4 h-4 text-rose-600 dark:text-rose-500" />
                Active Windows Firewall Rules (IFX Managed)
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                Persisted in local SQLite database and actively enforced in Windows Advanced Firewall.
              </p>
            </div>
          </div>

          {rules.length === 0 ? (
            <div className="py-12 text-center text-xs font-mono text-slate-400">
              No active firewall block rules. Use the socket table or DNS view to block suspicious IPs, domains, or executables.
            </div>
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-slate-800/60 font-mono text-xs">
              {rules.map((rule) => (
                <div key={rule.id} className="py-3 flex items-center justify-between">
                  <div>
                    <div className="flex items-center space-x-2">
                      <span className="px-2 py-0.5 rounded-md text-[10px] font-bold bg-rose-100 dark:bg-rose-500/20 text-rose-700 dark:text-rose-400 border border-rose-200 dark:border-rose-500/40">
                        {rule.targetType.toUpperCase()} BLOCK
                      </span>
                      <span className="font-bold text-slate-900 dark:text-slate-100">{rule.targetValue}</span>
                    </div>
                    <div className="text-[10px] text-slate-500 dark:text-slate-400 mt-0.5">
                      Rule: {rule.ruleName} • Created: {new Date(rule.createdAt).toLocaleString()}
                    </div>
                  </div>

                  <button
                    onClick={() => handleDeleteRule(rule.id, rule.ruleName)}
                    className="flex items-center space-x-1.5 px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-emerald-50 dark:hover:bg-emerald-950/40 text-slate-700 dark:text-slate-400 hover:text-emerald-700 dark:hover:text-emerald-400 border border-slate-200 dark:border-slate-700 hover:border-emerald-300 dark:hover:border-emerald-600 transition text-xs font-semibold"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>Unblock / Delete Rule</span>
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
