import { useEffect, useRef, useState, useCallback } from 'react';
import { TelemetryEnvelope } from '../types';
import { initSessionToken, requestWsTicket } from '../services/api';

export interface SecurityFeedEvent {
  id: string;
  type: string;
  timestamp: string;
  title: string;
  details: string;
  severity: 'info' | 'warning' | 'critical';
}

export function useTelemetryWs(onEvent?: (event: TelemetryEnvelope) => void) {
  const [isConnected, setIsConnected] = useState(false);
  const [events, setEvents] = useState<SecurityFeedEvent[]>([]);
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimeoutRef = useRef<number | null>(null);
  const unmountedRef = useRef(false);

  const addEvent = useCallback((event: SecurityFeedEvent) => {
    setEvents(prev => [event, ...prev].slice(0, 150)); // keep latest 150 events
  }, []);

  const connect = useCallback(async () => {
    if (unmountedRef.current) return;

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    await initSessionToken();
    let ticket = await requestWsTicket();
    if (!ticket && !unmountedRef.current) {
      // Recover cleanly after backend restart / session token rotation
      await initSessionToken(true);
      ticket = await requestWsTicket();
    }
    if (unmountedRef.current) return;

    if (!ticket) {
      reconnectTimeoutRef.current = window.setTimeout(connect, 3000);
      return;
    }

    const wsUrl = `${protocol}//${window.location.host}/ws/telemetry?ticket=${encodeURIComponent(ticket)}`;

    try {
      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        setIsConnected(true);
        addEvent({
          id: Math.random().toString(),
          type: 'SYSTEM',
          timestamp: new Date().toISOString(),
          title: 'EDR Telemetry Stream Connected',
          details: 'Live bidirectional user-mode process and socket telemetry stream initialized.',
          severity: 'info'
        });
      };

      ws.onmessage = (msgEvent) => {
        try {
          const envelope: TelemetryEnvelope = JSON.parse(msgEvent.data);

          if (onEvent) {
            onEvent(envelope);
          }

          // Transform into human-readable feed entry
          if (envelope.type === 'ADMIN_ALERT') {
            addEvent({
              id: Math.random().toString(),
              type: 'ADMIN_ALERT',
              timestamp: envelope.timestamp,
              title: `Admin Execution: ${envelope.payload.processName}`,
              details: `Elevated PID ${envelope.payload.pid} logged in encrypted forensic chain (media sensors captured strictly per consent).`,
              severity: 'critical'
            });
          } else if (envelope.type === 'AUDIO_READY') {
            addEvent({
              id: Math.random().toString(),
              type: 'AUDIO_READY',
              timestamp: envelope.timestamp,
              title: `Forensic Audio Recorded`,
              details: `Incident ${envelope.payload.incidentId?.substring(0, 8) || 'Unknown'}: Encrypted local audio recording ready for playback.`,
              severity: 'info'
            });
          } else if (envelope.type === 'SPYWARE_ALERT') {
            addEvent({
              id: Math.random().toString(),
              type: 'SPYWARE',
              timestamp: envelope.timestamp,
              title: `Heuristic Alert: ${envelope.payload.processName}`,
              details: `${envelope.payload.threatType}: ${envelope.payload.details}`,
              severity: 'critical'
            });
          } else if (envelope.type === 'PERSISTENCE_ALERT') {
            const p = envelope.payload || {};
            const actionLabel = p.type || p.action || 'MODIFIED';
            addEvent({
              id: Math.random().toString(),
              type: 'PERSISTENCE',
              timestamp: envelope.timestamp,
              title: `Persistence ${actionLabel}: ${p.name || p.targetPath || 'Entry'}`,
              details: `${actionLabel} at ${p.location || p.category || 'Autoruns'}`,
              severity: 'warning'
            });
          } else if (envelope.type === 'RANSOMWARE_BLOCKED') {
            const p = envelope.payload || {};
            const simTag = p.isSimulation ? '[SIMULATION] ' : '';
            addEvent({
              id: Math.random().toString(),
              type: 'RANSOMWARE',
              timestamp: envelope.timestamp,
              title: `${simTag}Ransomware Canary Alert`,
              details: p.details || `${p.processName || 'Unknown Process'} (PID ${p.pid ?? 'Unknown'}): Canary file triggered (${p.action || 'ALERTED'}).`,
              severity: 'critical'
            });
          } else if (envelope.type === 'STEALER_BLOCKED') {
            const p = envelope.payload || {};
            const simTag = p.isSimulation ? '[SIMULATION] ' : '';
            addEvent({
              id: Math.random().toString(),
              type: 'STEALER',
              timestamp: envelope.timestamp,
              title: `${simTag}Credential Trap Alert`,
              details: `${p.processName || 'Unknown'} (${p.action || 'DETECTED'}) on ${p.targetFile || p.targetBrowser || 'protected credential file'}.`,
              severity: 'critical'
            });
          } else if (envelope.type === 'BADUSB_ALERT') {
            const p = envelope.payload || {};
            const simTag = p.isSimulation ? '[SIMULATION] ' : '';
            addEvent({
              id: Math.random().toString(),
              type: 'BADUSB',
              timestamp: envelope.timestamp,
              title: `${simTag}HID Device Attached: ${p.vendorName || p.deviceId || 'USB Keyboard'}`,
              details: p.details || p.risk || 'New HID keyboard device detected via Win32 enumeration.',
              severity: 'warning'
            });
          } else if (envelope.type === 'CLIPBOARD_ALERT') {
            const p = envelope.payload || {};
            addEvent({
              id: Math.random().toString(),
              type: 'CLIPBOARD',
              timestamp: envelope.timestamp,
              title: `Clipboard Secret Pattern: ${p.secretType || 'Sensitive Data'}`,
              details: `${p.snippet || '[REDACTED]'} — ${p.message || 'Scheduled for auto-wipe.'}`,
              severity: 'warning'
            });
          } else if (envelope.type === 'THREAT_NEUTRALIZED') {
            const p = envelope.payload || {};
            const procLabel = p.processName ? `: ${p.processName}` : '';
            addEvent({
              id: Math.random().toString(),
              type: 'DEFENSE',
              timestamp: envelope.timestamp,
              title: `Defense Action${procLabel}`,
              details: p.reason || p.details || 'Threat alert processed.',
              severity: 'critical'
            });
          }
        } catch { }
      };

      ws.onclose = () => {
        setIsConnected(false);
        wsRef.current = null;
        if (!unmountedRef.current) {
          reconnectTimeoutRef.current = window.setTimeout(connect, 3000);
        }
      };

      ws.onerror = () => {
        ws.close();
      };
    } catch {
      if (!unmountedRef.current) {
        reconnectTimeoutRef.current = window.setTimeout(connect, 3000);
      }
    }
  }, [addEvent, onEvent]);

  useEffect(() => {
    unmountedRef.current = false;
    connect();
    return () => {
      unmountedRef.current = true;
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
        reconnectTimeoutRef.current = null;
      }
      if (wsRef.current) {
        wsRef.current.onclose = null;
        wsRef.current.onerror = null;
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [connect]);

  return { isConnected, events, clearEvents: () => setEvents([]) };
}

