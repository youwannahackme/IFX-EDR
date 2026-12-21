import React from 'react';
import {
  ShieldAlert,
  Activity,
  Cpu,
  Radio,
  EyeOff,
  FolderLock,
  FolderTree,
  Globe,
  Usb,
  Sparkles
} from 'lucide-react';

export type NavView =
  | 'overview'
  | 'processes'
  | 'network'
  | 'map'
  | 'persistence'
  | 'spyware'
  | 'vault'
  | 'peripherals'
  | 'stealer'
  | 'ai';

interface SidebarProps {
  currentView: NavView;
  onSelectView: (view: NavView) => void;
  isConnected: boolean;
  alertCount: number;
  counts?: {
    processes?: number;
    network?: number;
    map?: number;
    persistence?: number;
    spyware?: number;
    vault?: number;
    peripherals?: number;
    stealer?: number;
  };
}

interface NavItem {
  id: NavView;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  count?: number;
  isAlert?: boolean;
}

interface NavSection {
  title?: string;
  items: NavItem[];
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentView,
  onSelectView,
  isConnected,
  alertCount,
  counts
}) => {
  const navSections: NavSection[] = [
    {
      items: [
        {
          id: 'overview',
          label: 'Security Overview',
          icon: Activity,
          count: alertCount > 0 ? alertCount : 0,
          isAlert: alertCount > 0
        }
      ]
    },
    {
      title: 'Host Telemetry & Audit',
      items: [
        { id: 'processes', label: 'Process Explorer', icon: Cpu, count: counts?.processes || 0, isAlert: false },
        { id: 'network', label: 'Network & Sockets', icon: Radio, count: counts?.network || 0, isAlert: false },
        { id: 'map', label: 'Global Threat Map', icon: Globe, count: 0, isAlert: false },
        { id: 'persistence', label: 'Autoruns & Persistence', icon: FolderTree, count: counts?.persistence || 0, isAlert: false }
      ]
    },
    {
      title: 'Personal Active Defense',
      items: [
        { id: 'stealer', label: 'Stealer & Honeypots', icon: ShieldAlert, count: counts?.stealer || 0, isAlert: (counts?.stealer || 0) > 0 },
        { id: 'peripherals', label: 'Peripheral Security', icon: Usb, count: counts?.peripherals || 0, isAlert: (counts?.peripherals || 0) > 0 },
        { id: 'spyware', label: 'Anti-Spyware Shield', icon: EyeOff, count: counts?.spyware || 0, isAlert: (counts?.spyware || 0) > 0 }
      ]
    },
    {
      title: 'Forensics & Evidence',
      items: [
        { id: 'vault', label: 'Forensic Incident Vault', icon: FolderLock, count: counts?.vault || 0, isAlert: (counts?.vault || 0) > 0 },
        { id: 'ai', label: 'AI Security Analyst', icon: Sparkles, count: 0, isAlert: false }
      ]
    }
  ];

  return (
    <aside className="relative z-20 w-64 bg-gradient-to-b from-[#fff2f8]/95 via-[#ffeff7]/95 to-[#fde4f1]/95 dark:from-[#160a21] dark:via-[#12081b] dark:to-[#180b24] border-r border-pink-200/80 dark:border-pink-500/20 flex flex-col justify-between h-screen select-none transition-colors duration-200 shrink-0 shadow-sm shadow-pink-200/30 dark:shadow-black/50">
      <div className="flex flex-col h-full overflow-hidden">
        {/* Brand Header */}
        <div className="h-16 px-5 border-b border-pink-200/70 dark:border-pink-900/40 flex items-center justify-between shrink-0">
          <div className="flex items-center space-x-2.5">
            <img
              src="/ifx-logo.svg"
              alt="IFX Logo"
              className="w-9 h-9 rounded-xl object-contain shadow-md shadow-pink-500/25 shrink-0"
            />
            <div className="font-bold text-slate-900 dark:text-pink-50 text-base tracking-tight">
              IFX
            </div>
          </div>

          {/* WebSocket Status Indicator */}
          <div className="flex items-center" title={isConnected ? 'Telemetry WebSocket Connected' : 'Reconnecting to Telemetry...'}>
            <span className={`w-2 h-2 rounded-full ${isConnected ? 'bg-emerald-500 animate-pulse shadow-sm shadow-emerald-400/60' : 'bg-amber-500'}`} />
          </div>
        </div>

        {/* Categorized Navigation Menu */}
        <nav className="flex-1 overflow-y-auto px-3 py-3 space-y-4">
          {navSections.map((section, sIdx) => (
            <div key={sIdx} className="space-y-1">
              {section.title && (
                <div className="px-3 pt-2 pb-1 text-[10px] font-bold text-pink-900/45 dark:text-pink-300/45 uppercase tracking-wider">
                  {section.title}
                </div>
              )}
              <div className="space-y-0.5">
                {section.items.map((item) => {
                  const Icon = item.icon;
                  const active = currentView === item.id;
                  return (
                    <button
                      key={item.id}
                      onClick={() => onSelectView(item.id)}
                      className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs font-medium transition-all ${
                        active
                          ? 'bg-gradient-to-r from-pink-100/95 to-pink-50/90 dark:from-pink-500/20 dark:to-fuchsia-500/10 text-pink-700 dark:text-pink-300 font-semibold border border-pink-200/90 dark:border-pink-500/35 shadow-sm shadow-pink-200/40'
                          : 'text-slate-700 dark:text-pink-100/75 hover:text-pink-700 dark:hover:text-pink-200 hover:bg-pink-100/55 dark:hover:bg-pink-500/10 border border-transparent'
                      }`}
                    >
                      <div className="flex items-center space-x-2.5">
                        <Icon className={`w-4 h-4 ${active ? 'text-pink-600 dark:text-pink-400' : 'text-pink-500/75 dark:text-pink-400/65'}`} />
                        <span>{item.label}</span>
                      </div>
                      {typeof item.count === 'number' && item.count > 0 && (
                        <span
                          className={`px-2 py-0.5 text-[10px] font-mono rounded-full font-bold ${
                            item.isAlert
                              ? 'bg-pink-200/85 dark:bg-pink-500/25 text-pink-700 dark:text-pink-300 border border-pink-300/80 dark:border-pink-500/40'
                              : 'bg-pink-100/85 dark:bg-pink-950/60 text-pink-700/80 dark:text-pink-300/80 border border-pink-200/80 dark:border-pink-800/50'
                          }`}
                        >
                          {item.count}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>
      </div>
    </aside>
  );
};
