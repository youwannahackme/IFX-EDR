import type { AiStatusResponse } from '../../types';

export const AI_STATUS_POLL_INTERVAL_MS = 30_000;

export interface AiAvailabilityViewState {
  isReady: boolean;
  badgeText: string;
  tone: 'ready' | 'disabled' | 'offline';
}

export function deriveAiAvailabilityState(status: AiStatusResponse | null): AiAvailabilityViewState {
  const isReady = Boolean(
    status?.enabled &&
    status?.available &&
    status?.configuredModelInstalled &&
    status?.inferenceHealthCheckPassed === true
  );

  if (isReady) {
    return {
      isReady: true,
      badgeText: `ONLINE • ${status?.configuredModel}`,
      tone: 'ready'
    };
  }

  if (status?.enabled === false) {
    return {
      isReady: false,
      badgeText: 'AI OFFLINE (DISABLED — DETERMINISTIC EDR ACTIVE)',
      tone: 'disabled'
    };
  }

  return {
    isReady: false,
    badgeText: `AI OFFLINE • ${status?.configuredModel || 'qwen3:8b'} UNAVAILABLE (DETERMINISTIC EDR ACTIVE)`,
    tone: 'offline'
  };
}

export interface AiStatusPollerOptions {
  fetchStatus: (signal: AbortSignal) => Promise<AiStatusResponse>;
  onStatus: (status: AiStatusResponse) => void;
  onError?: (err: unknown) => void;
  onPendingChange?: (inFlight: boolean) => void;
  intervalMs?: number;
  setIntervalFn?: (cb: () => void, ms: number) => ReturnType<typeof setInterval>;
  clearIntervalFn?: (id: ReturnType<typeof setInterval>) => void;
  visibilityTarget?: {
    readonly visibilityState: string;
    addEventListener: (type: 'visibilitychange', listener: () => void) => void;
    removeEventListener: (type: 'visibilitychange', listener: () => void) => void;
  } | null;
}

export interface AiStatusPollerHandle {
  refreshNow: () => Promise<boolean>;
  isInFlight: () => boolean;
  dispose: () => void;
}

/**
 * Lightweight, leak-safe AI status poller:
 * - Polls status ONLY (never reloads investigation targets) on a 30s cadence while active
 * - Refreshes immediately when the page returns to visible foreground
 * - Guards against overlapping in-flight requests
 * - Aborts and ignores stale responses after unmount/disposal
 */
export function createAiStatusPoller(options: AiStatusPollerOptions): AiStatusPollerHandle {
  const intervalMs = options.intervalMs ?? AI_STATUS_POLL_INTERVAL_MS;
  const setInt = options.setIntervalFn ?? ((cb, ms) => setInterval(cb, ms));
  const clearInt = options.clearIntervalFn ?? ((id) => clearInterval(id));
  const visTarget = options.visibilityTarget !== undefined
    ? options.visibilityTarget
    : (typeof document !== 'undefined' ? document : null);

  let disposed = false;
  let inFlight = false;
  let activeController: AbortController | null = null;
  let requestSeq = 0;

  const refreshNow = async (): Promise<boolean> => {
    if (disposed || inFlight) {
      return false;
    }

    inFlight = true;
    options.onPendingChange?.(true);
    const controller = new AbortController();
    activeController = controller;
    const seq = ++requestSeq;

    try {
      const nextStatus = await options.fetchStatus(controller.signal);
      if (disposed || controller.signal.aborted || seq !== requestSeq) {
        return false;
      }
      options.onStatus(nextStatus);
      return true;
    } catch (err) {
      if (!disposed && !controller.signal.aborted) {
        options.onError?.(err);
      }
      return false;
    } finally {
      if (activeController === controller) {
        activeController = null;
      }
      inFlight = false;
      if (!disposed) {
        options.onPendingChange?.(false);
      }
    }
  };

  const handleVisibilityChange = () => {
    if (!disposed && visTarget && visTarget.visibilityState === 'visible') {
      void refreshNow();
    }
  };

  const timerId = setInt(() => {
    if (!disposed && (!visTarget || visTarget.visibilityState === 'visible')) {
      void refreshNow();
    }
  }, intervalMs);

  visTarget?.addEventListener('visibilitychange', handleVisibilityChange);

  const dispose = () => {
    if (disposed) return;
    disposed = true;
    clearInt(timerId);
    visTarget?.removeEventListener('visibilitychange', handleVisibilityChange);
    if (activeController) {
      activeController.abort();
      activeController = null;
    }
  };

  return {
    refreshNow,
    isInFlight: () => inFlight,
    dispose
  };
}
