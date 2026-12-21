import React from 'react';
import { Settings, RefreshCw, Sun, Moon, Radio } from 'lucide-react';
import { useTheme } from '../../context/ThemeContext';
import type { CaptureStatusPayload } from '../../types';

interface HeaderProps {
  title: string;
  subtitle: string;
  onOpenSettings: () => void;
  onRefresh?: () => void;
  isRefreshing?: boolean;
  activeCapture?: CaptureStatusPayload | null;
}

export const Header: React.FC<HeaderProps> = ({
  title,
  subtitle,
  onOpenSettings,
  onRefresh,
  isRefreshing = false,
  activeCapture
}) => {
  const { theme, toggleTheme } = useTheme();

  return (
    <header className="relative z-20 h-16 bg-white/80 dark:bg-[#140a1f]/95 border-b border-pink-200/80 dark:border-pink-500/20 px-6 flex items-center justify-between select-none transition-colors duration-200 shrink-0">
      <div className="flex items-center space-x-4">
        <div>
          <h1 className="text-sm font-bold text-slate-900 dark:text-pink-50 leading-tight">
            {title}
          </h1>
          <p className="text-[11px] text-pink-950/55 dark:text-pink-200/65 font-medium">{subtitle}</p>
        </div>
      </div>

      <div className="flex items-center space-x-2.5">
        {/* Visible Active Forensic Capture Indicator (only rendered during an authorized capture) */}
        {activeCapture?.active && (
          <div
            className="flex items-center space-x-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold border bg-pink-50/95 dark:bg-pink-500/15 text-pink-700 dark:text-pink-300 border-pink-200 dark:border-pink-500/40"
            title={activeCapture.purpose || 'Authorized forensic capture in progress'}
          >
            <Radio className="w-3 h-3 text-pink-600 dark:text-pink-400 animate-pulse" />
            <span>Capturing {activeCapture.sensor}</span>
          </div>
        )}

        {/* Action: Refresh */}
        {onRefresh && (
          <button
            onClick={onRefresh}
            disabled={isRefreshing}
            className="p-1.5 text-pink-900/65 dark:text-pink-200/75 hover:text-pink-700 dark:hover:text-pink-200 hover:bg-pink-100/80 dark:hover:bg-pink-500/15 rounded-full transition"
            title="Refresh View"
          >
            <RefreshCw className={`w-4 h-4 ${isRefreshing ? 'animate-spin text-pink-600' : ''}`} />
          </button>
        )}

        {/* Action: Theme Switcher */}
        <button
          onClick={toggleTheme}
          className="p-1.5 text-pink-900/65 dark:text-pink-200/75 hover:text-pink-700 dark:hover:text-pink-200 hover:bg-pink-100/80 dark:hover:bg-pink-500/15 rounded-full transition"
          title={`Switch to ${theme === 'light' ? 'Dark' : 'Light'} Mode`}
        >
          {theme === 'light' ? (
            <Moon className="w-4 h-4" />
          ) : (
            <Sun className="w-4 h-4 text-amber-300" />
          )}
        </button>

        {/* Action: Settings */}
        <button
          onClick={onOpenSettings}
          className="p-1.5 text-pink-900/65 dark:text-pink-200/75 hover:text-pink-700 dark:hover:text-pink-200 hover:bg-pink-100/80 dark:hover:bg-pink-500/15 rounded-full transition"
          title="Open Settings"
        >
          <Settings className="w-4 h-4" />
        </button>
      </div>
    </header>
  );
};
