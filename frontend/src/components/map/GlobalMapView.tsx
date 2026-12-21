import React, { useRef, useEffect, useState, useMemo, useCallback } from 'react';
import {
  Globe,
  Play,
  Pause,
  Activity,
  ArrowUpRight,
  RefreshCw,
  ZoomIn,
  ZoomOut,
  RotateCcw
} from 'lucide-react';
import type { SocketConnection, HostLocationInfo } from '../../types';
import { useTheme } from '../../context/ThemeContext';
import { api } from '../../services/api';
import { WORLD_POLYGONS } from './worldGeoData';

interface GlobalMapViewProps {
  connections: SocketConnection[];
  onRefresh?: () => void;
}

interface GeoPoint {
  id: string;
  name: string;
  city: string;
  country: string;
  countryCode: string;
  lat: number;
  lon: number;
  ip: string;
  processName: string;
  pid: number;
  protocol: string;
  isp: string;
  isSuspicious: boolean;
  state: string;
  distanceKm: number;
  estPingMs: number;
}

interface ArcParticle {
  startX: number;
  startY: number;
  endX: number;
  endY: number;
  controlX: number;
  controlY: number;
  progress: number;
  speed: number;
  color: string;
  destPoint: GeoPoint;
}

interface Ripple {
  x: number;
  y: number;
  radius: number;
  maxRadius: number;
  alpha: number;
  color: string;
}

// Calculate Great Circle Haversine Distance (km)
function haversineDistance(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const R = 6371;
  const dLat = ((lat2 - lat1) * Math.PI) / 180;
  const dLon = ((lon2 - lon1) * Math.PI) / 180;
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos((lat1 * Math.PI) / 180) *
      Math.cos((lat2 * Math.PI) / 180) *
      Math.sin(dLon / 2) *
      Math.sin(dLon / 2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return Math.round(R * c);
}

// Convert any color (hex, rgb, rgba) to rgba with specific alpha opacity
function applyAlpha(color: string, alpha: number): string {
  const a = Math.max(0, Math.min(1, alpha));
  if (color.startsWith('#')) {
    const hex = color.slice(1);
    if (hex.length === 6) {
      const r = parseInt(hex.substring(0, 2), 16);
      const g = parseInt(hex.substring(2, 4), 16);
      const b = parseInt(hex.substring(4, 6), 16);
      return `rgba(${r}, ${g}, ${b}, ${a})`;
    }
  }
  if (color.startsWith('rgb')) {
    return color.replace(/rgba?\(([^)]+)\)/, (_, vals) => {
      const parts = vals.split(',').slice(0, 3).map((s: string) => s.trim());
      return `rgba(${parts[0]}, ${parts[1]}, ${parts[2]}, ${a})`;
    });
  }
  return color;
}

export const GlobalMapView: React.FC<GlobalMapViewProps> = ({
  connections,
  onRefresh
}) => {
  const { theme } = useTheme();
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  const [isPlaying, setIsPlaying] = useState(true);
  const [speedMultiplier, setSpeedMultiplier] = useState(1);
  const [filterType, setFilterType] = useState<'all' | 'established' | 'suspicious'>('all');
  const [hoveredPoint, setHoveredPoint] = useState<GeoPoint | null>(null);
  const [tooltipPos, setTooltipPos] = useState<{ x: number; y: number } | null>(null);

  // Zoom & Pan transformation state
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const isDraggingRef = useRef(false);
  const dragStartRef = useRef({ x: 0, y: 0 });

  // Local host location state
  const [hostLocation, setHostLocation] = useState<HostLocationInfo>({
    ip: '127.0.0.1',
    country: 'Local Host',
    countryCode: 'LOC',
    city: 'Local Endpoint',
    latitude: 0,
    longitude: 0,
    isp: 'Resolving Host Location...',
    timezone: 'UTC'
  });

  const syncHostLocation = useCallback(async () => {
    try {
      const hostRes = await api.getHostLocation();
      if (hostRes) {
        setHostLocation(hostRes);
      }
    } catch {
      // Keep local fallback
    }
  }, []);

  // Ensure External GeoIP stays enabled on existing backends and fetch host location
  useEffect(() => {
    let active = true;
    const initGeoIp = async () => {
      try {
        const settings = await api.getSettings();
        if (settings && !settings.enableExternalGeoIp) {
          await api.saveSettings({ enableExternalGeoIp: true });
          if (active && onRefresh) {
            onRefresh();
          }
        }
      } catch {
        // Proceed with host location lookup even if settings check fails
      }
      if (active) {
        await syncHostLocation();
      }
    };
    initGeoIp();
    return () => {
      active = false;
    };
  }, [syncHostLocation, onRefresh]);

  const handleManualRefresh = () => {
    syncHostLocation();
    if (onRefresh) {
      onRefresh();
    }
  };

  // Filter actual remote outbound connections from host
  const remoteSockets = useMemo(() => {
    return connections.filter((c) => {
      if (c.isLocal || !c.remoteEndpoint || c.remoteEndpoint === '*:*') return false;
      if (
        c.remoteEndpoint.startsWith('127.') ||
        c.remoteEndpoint.startsWith('0.0.0.0') ||
        c.remoteEndpoint.startsWith('[::1]') ||
        c.remoteEndpoint.startsWith('[::]')
      ) return false;
      if (filterType === 'established') return c.state === 'ESTABLISHED';
      if (filterType === 'suspicious') return c.isSuspicious;
      return true;
    });
  }, [connections, filterType]);

  // Map sockets to exact real geographical coordinates
  const mappedPoints = useMemo<GeoPoint[]>(() => {
    const valid = remoteSockets.filter(
      (s) => s.latitude != null && s.longitude != null && (s.latitude !== 0 || s.longitude !== 0)
    );

    if (valid.length === 0) {
      return [];
    }

    return valid.map((sock, idx) => {
      // Deterministic slight micro-jitter for sockets landing in the exact same data center
      const seed = Math.abs((sock.remoteEndpoint + sock.pid).split('').reduce((a, b) => ((a << 5) - a) + b.charCodeAt(0), 0));
      const jitterLat = ((seed % 100) - 50) * 0.035;
      const jitterLon = (((seed >> 3) % 100) - 50) * 0.035;

      const lat = (sock.latitude ?? 37.42) + jitterLat;
      const lon = (sock.longitude ?? -122.08) + jitterLon;
      const dist = haversineDistance(hostLocation.latitude, hostLocation.longitude, lat, lon);

      return {
        id: `sock_${idx}_${sock.pid}_${sock.remoteEndpoint}`,
        name: `${sock.city || 'Edge Gateway'}, ${sock.country || 'Global'}`,
        city: sock.city || 'Edge Point',
        country: sock.country || 'Global Internet',
        countryCode: sock.countryCode || 'WAN',
        lat,
        lon,
        ip: sock.remoteEndpoint,
        processName: sock.processName,
        pid: sock.pid,
        protocol: sock.protocol || 'TCP',
        isp: sock.isp || 'Public Autonomous System',
        isSuspicious: sock.isSuspicious,
        state: sock.state || 'ESTABLISHED',
        distanceKm: dist,
        estPingMs: Math.round(dist * 0.0095 + 18)
      };
    });
  }, [remoteSockets, hostLocation]);

  const mappedPointsRef = useRef<GeoPoint[]>(mappedPoints);
  mappedPointsRef.current = mappedPoints;

  // Convert lat/lon into screen coordinates with pan and zoom support
  const geoToCanvas = useCallback((lat: number, lon: number, width: number, height: number, z = zoom, p = pan) => {
    // Equirectangular projection
    const baseX = ((lon + 180) / 360) * width;
    const baseY = ((90 - lat) / 180) * height;

    // Apply pan & zoom centered
    const cx = width / 2;
    const cy = height / 2;
    const x = cx + (baseX - cx) * z + p.x;
    const y = cy + (baseY - cy) * z + p.y;
    return { x, y };
  }, [zoom, pan]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animationFrameId: number;
    let particles: ArcParticle[] = [];
    let ripples: Ripple[] = [];
    let radarAngle = 0;
    let pulseWaveRadius = 0;

    const isDark = theme !== 'light';

    // High-contrast Pink / Rose SOC Cyber Palette
    const colors = {
      oceanBg: isDark ? '#0d0714' : '#fff5fa',
      landFill: isDark ? '#1c0f2b' : '#f9d8e9',
      landBorder: isDark ? 'rgba(244, 114, 182, 0.45)' : 'rgba(219, 39, 119, 0.42)',
      landGlow: isDark ? 'rgba(236, 72, 153, 0.25)' : 'rgba(219, 39, 119, 0.14)',
      gridLines: isDark ? 'rgba(88, 28, 135, 0.32)' : 'rgba(244, 182, 212, 0.55)',
      equatorLine: isDark ? 'rgba(244, 114, 182, 0.28)' : 'rgba(219, 39, 119, 0.28)',
      hostCore: '#db2777',
      hostPulse: '#f472b6',
      arcNormalGlow: isDark ? 'rgba(236, 72, 153, 0.22)' : 'rgba(219, 39, 119, 0.18)',
      arcNormalCore: isDark ? 'rgba(244, 114, 182, 0.85)' : 'rgba(219, 39, 119, 0.82)',
      arcSuspiciousGlow: 'rgba(225, 29, 72, 0.30)',
      arcSuspiciousCore: 'rgba(244, 63, 94, 0.98)',
      particleNormal: isDark ? '#f472b6' : '#db2777',
      particleSuspicious: '#e11d48',
      destNode: isDark ? '#f472b6' : '#db2777',
      radarSweep: isDark ? 'rgba(236, 72, 153, 0.10)' : 'rgba(219, 39, 119, 0.08)'
    };

    // Pre-calculate Offscreen Canvas for smooth 60 FPS continent rendering
    let offscreenCanvas: HTMLCanvasElement | null = null;
    let offscreenCtx: CanvasRenderingContext2D | null = null;
    let lastRenderedZoom = -1;
    let lastRenderedPan = { x: -99999, y: -99999 };
    let lastRenderedWidth = 0;
    let lastRenderedHeight = 0;

    const renderStaticMap = (width: number, height: number) => {
      if (!offscreenCanvas) {
        offscreenCanvas = document.createElement('canvas');
      }
      offscreenCanvas.width = width * window.devicePixelRatio;
      offscreenCanvas.height = height * window.devicePixelRatio;
      offscreenCtx = offscreenCanvas.getContext('2d');
      if (!offscreenCtx) return;

      offscreenCtx.scale(window.devicePixelRatio, window.devicePixelRatio);
      offscreenCtx.clearRect(0, 0, width, height);

      // 1. Ocean Depth Gradient
      const oceanGrad = offscreenCtx.createRadialGradient(
        width / 2, height / 2, width * 0.1,
        width / 2, height / 2, width * 0.7
      );
      if (isDark) {
        oceanGrad.addColorStop(0, '#160924');
        oceanGrad.addColorStop(1, '#0d0714');
      } else {
        oceanGrad.addColorStop(0, '#fff7fb');
        oceanGrad.addColorStop(1, '#fce7f3');
      }
      offscreenCtx.fillStyle = oceanGrad;
      offscreenCtx.fillRect(0, 0, width, height);

      // 2. Coordinate Grid Lines
      offscreenCtx.strokeStyle = colors.gridLines;
      offscreenCtx.lineWidth = 0.5;

      // Parallels (Latitude)
      for (let lat = -60; lat <= 80; lat += 20) {
        const y = geoToCanvas(lat, 0, width, height).y;
        offscreenCtx.beginPath();
        offscreenCtx.moveTo(0, y);
        offscreenCtx.lineTo(width, y);
        offscreenCtx.stroke();
      }

      // Meridians (Longitude)
      for (let lon = -150; lon <= 180; lon += 30) {
        const x = geoToCanvas(0, lon, width, height).x;
        offscreenCtx.beginPath();
        offscreenCtx.moveTo(x, 0);
        offscreenCtx.lineTo(x, height);
        offscreenCtx.stroke();
      }

      // Highlight Equator & Prime Meridian
      offscreenCtx.strokeStyle = colors.equatorLine;
      offscreenCtx.lineWidth = 1;
      const eqY = geoToCanvas(0, 0, width, height).y;
      offscreenCtx.beginPath();
      offscreenCtx.moveTo(0, eqY);
      offscreenCtx.lineTo(width, eqY);
      offscreenCtx.stroke();

      const pmX = geoToCanvas(0, 0, width, height).x;
      offscreenCtx.beginPath();
      offscreenCtx.moveTo(pmX, 0);
      offscreenCtx.lineTo(pmX, height);
      offscreenCtx.stroke();

      // 3. Render 286 Realistic Country Polygons from Natural Earth
      offscreenCtx.shadowColor = colors.landGlow;
      offscreenCtx.shadowBlur = 6;
      offscreenCtx.fillStyle = colors.landFill;
      offscreenCtx.strokeStyle = colors.landBorder;
      offscreenCtx.lineWidth = 0.85;

      WORLD_POLYGONS.forEach((country) => {
        if (!country.pts || country.pts.length < 3) return;
        offscreenCtx!.beginPath();
        country.pts.forEach(([lon, lat], idx) => {
          const pt = geoToCanvas(lat, lon, width, height);
          if (idx === 0) offscreenCtx!.moveTo(pt.x, pt.y);
          else offscreenCtx!.lineTo(pt.x, pt.y);
        });
        offscreenCtx!.closePath();
        offscreenCtx!.fill();
        offscreenCtx!.stroke();
      });

      offscreenCtx.shadowBlur = 0;
    };

    // Resize handler
    const updateCanvasSize = () => {
      const rect = canvas.getBoundingClientRect();
      canvas.width = rect.width * window.devicePixelRatio;
      canvas.height = rect.height * window.devicePixelRatio;
      ctx.scale(window.devicePixelRatio, window.devicePixelRatio);
    };
    updateCanvasSize();
    window.addEventListener('resize', updateCanvasSize);

    // Initialize particles along real great circle arcs
    let lastPointsSignature = '';
    const initParticles = () => {
      const rect = canvas.getBoundingClientRect();
      const hostPos = geoToCanvas(hostLocation.latitude, hostLocation.longitude, rect.width, rect.height);
      const currentPoints = mappedPointsRef.current;

      particles = [];
      currentPoints.forEach((dest, i) => {
        const destPos = geoToCanvas(dest.lat, dest.lon, rect.width, rect.height);

        // Control point for quadratic curve (bowed with altitude)
        const midX = (hostPos.x + destPos.x) / 2;
        const midY = (hostPos.y + destPos.y) / 2;
        const dist = Math.hypot(destPos.x - hostPos.x, destPos.y - hostPos.y);
        const curveOffset = Math.min(dist * 0.38, 140);
        const controlX = midX;
        const controlY = midY - curveOffset;

        const countPerArc = dest.isSuspicious ? 3 : 2;
        for (let j = 0; j < countPerArc; j++) {
          particles.push({
            startX: hostPos.x,
            startY: hostPos.y,
            endX: destPos.x,
            endY: destPos.y,
            controlX,
            controlY,
            progress: (j / countPerArc + (i * 0.17)) % 1,
            speed: (0.0035 + (j * 0.001) + (i % 4) * 0.0008) * speedMultiplier,
            color: dest.isSuspicious ? colors.particleSuspicious : colors.particleNormal,
            destPoint: dest
          });
        }
      });
    };
    initParticles();
    lastPointsSignature = mappedPointsRef.current
      .map((p) => `${p.id}:${p.lat.toFixed(2)}:${p.lon.toFixed(2)}:${p.isSuspicious ? 1 : 0}`)
      .join('|');

    // Main animation loop
    const render = () => {
      const rect = canvas.getBoundingClientRect();
      const width = rect.width;
      const height = rect.height;
      const currentPoints = mappedPointsRef.current;
      const currentSig = currentPoints
        .map((p) => `${p.id}:${p.lat.toFixed(2)}:${p.lon.toFixed(2)}:${p.isSuspicious ? 1 : 0}`)
        .join('|');

      // Check if offscreen cache needs redraw (pan/zoom/size changed)
      if (
        lastRenderedZoom !== zoom ||
        lastRenderedPan.x !== pan.x ||
        lastRenderedPan.y !== pan.y ||
        lastRenderedWidth !== width ||
        lastRenderedHeight !== height
      ) {
        renderStaticMap(width, height);
        lastRenderedZoom = zoom;
        lastRenderedPan = { ...pan };
        lastRenderedWidth = width;
        lastRenderedHeight = height;
        initParticles();
        lastPointsSignature = currentSig;
      } else if (currentSig !== lastPointsSignature) {
        initParticles();
        lastPointsSignature = currentSig;
      }

      ctx.clearRect(0, 0, width, height);

      // 1. Draw Pre-rendered Realistic Vector Map
      if (offscreenCanvas) {
        ctx.drawImage(offscreenCanvas, 0, 0, width, height);
      }

      const hostPos = geoToCanvas(hostLocation.latitude, hostLocation.longitude, width, height);

      // 2. Animated Circular Radar Sweep from Host Station
      if (isPlaying) {
        radarAngle += 0.02 * speedMultiplier;
        if (radarAngle >= Math.PI * 2) radarAngle = 0;
      }
      ctx.save();
      ctx.beginPath();
      ctx.moveTo(hostPos.x, hostPos.y);
      ctx.arc(hostPos.x, hostPos.y, Math.min(width, height) * 0.55 * zoom, radarAngle, radarAngle + 0.45);
      ctx.closePath();
      ctx.fillStyle = colors.radarSweep;
      ctx.fill();
      ctx.restore();

      // 3. Draw Connecting Cyber Bezier Arcs (Dual Layer Glow)
      currentPoints.forEach((dest) => {
        const destPos = geoToCanvas(dest.lat, dest.lon, width, height);
        const midX = (hostPos.x + destPos.x) / 2;
        const midY = (hostPos.y + destPos.y) / 2;
        const dist = Math.hypot(destPos.x - hostPos.x, destPos.y - hostPos.y);
        const curveOffset = Math.min(dist * 0.38, 140);
        const controlX = midX;
        const controlY = midY - curveOffset;

        // Outer Diffuse Arc Glow
        ctx.beginPath();
        ctx.moveTo(hostPos.x, hostPos.y);
        ctx.quadraticCurveTo(controlX, controlY, destPos.x, destPos.y);
        ctx.strokeStyle = dest.isSuspicious ? colors.arcSuspiciousGlow : colors.arcNormalGlow;
        ctx.lineWidth = dest.isSuspicious ? 4 : 2.5;
        ctx.stroke();

        // Inner Sharp Energetic Core
        ctx.beginPath();
        ctx.moveTo(hostPos.x, hostPos.y);
        ctx.quadraticCurveTo(controlX, controlY, destPos.x, destPos.y);
        ctx.strokeStyle = dest.isSuspicious ? colors.arcSuspiciousCore : colors.arcNormalCore;
        ctx.lineWidth = dest.isSuspicious ? 1.6 : 1.0;
        ctx.stroke();

        // Destination Station Node
        ctx.beginPath();
        ctx.arc(destPos.x, destPos.y, dest.isSuspicious ? 4.5 : 3.5, 0, Math.PI * 2);
        ctx.fillStyle = dest.isSuspicious ? '#f43f5e' : colors.destNode;
        ctx.shadowColor = dest.isSuspicious ? '#f43f5e' : colors.destNode;
        ctx.shadowBlur = 8;
        ctx.fill();
        ctx.shadowBlur = 0;

        // Node Halo Ring
        ctx.beginPath();
        ctx.arc(destPos.x, destPos.y, dest.isSuspicious ? 8 : 6, 0, Math.PI * 2);
        ctx.strokeStyle = dest.isSuspicious ? 'rgba(244, 63, 94, 0.45)' : 'rgba(236, 72, 153, 0.45)';
        ctx.lineWidth = 1;
        ctx.stroke();
      });

      // 4. Photonic Particles Traveling along Real Egress Arcs
      if (isPlaying) {
        particles.forEach((p) => {
          p.progress += p.speed;
          if (p.progress >= 1) {
            p.progress = 0;
            // Spawn impact ripple burst at real destination server
            ripples.push({
              x: p.endX,
              y: p.endY,
              radius: 2,
              maxRadius: p.destPoint.isSuspicious ? 26 : 18,
              alpha: 0.95,
              color: p.color
            });
          }

          // Calculate point on quadratic curve
          const t = p.progress;
          const curX = (1 - t) * (1 - t) * p.startX + 2 * (1 - t) * t * p.controlX + t * t * p.endX;
          const curY = (1 - t) * (1 - t) * p.startY + 2 * (1 - t) * t * p.controlY + t * t * p.endY;

          // Comet Tracer Tail
          const tailT = Math.max(0, t - 0.04);
          const tailX = (1 - tailT) * (1 - tailT) * p.startX + 2 * (1 - tailT) * tailT * p.controlX + tailT * tailT * p.endX;
          const tailY = (1 - tailT) * (1 - tailT) * p.startY + 2 * (1 - tailT) * tailT * p.controlY + tailT * tailT * p.endY;

          const grad = ctx.createLinearGradient(tailX, tailY, curX, curY);
          grad.addColorStop(0, 'rgba(0,0,0,0)');
          grad.addColorStop(1, p.color);

          ctx.beginPath();
          ctx.moveTo(tailX, tailY);
          ctx.lineTo(curX, curY);
          ctx.strokeStyle = grad;
          ctx.lineWidth = p.destPoint.isSuspicious ? 3.0 : 2.0;
          ctx.stroke();

          // Particle Head Glow
          ctx.beginPath();
          ctx.arc(curX, curY, p.destPoint.isSuspicious ? 3.5 : 2.5, 0, Math.PI * 2);
          ctx.fillStyle = '#ffffff';
          ctx.shadowColor = p.color;
          ctx.shadowBlur = 10;
          ctx.fill();
          ctx.shadowBlur = 0;
        });

        // 5. Update and Draw Impact Ripples
        for (let k = ripples.length - 1; k >= 0; k--) {
          const r = ripples[k];
          r.radius += 0.55 * speedMultiplier;
          r.alpha -= 0.025 * speedMultiplier;

          if (r.alpha <= 0) {
            ripples.splice(k, 1);
            continue;
          }

          ctx.beginPath();
          ctx.arc(r.x, r.y, r.radius, 0, Math.PI * 2);
          ctx.strokeStyle = applyAlpha(r.color, r.alpha);
          ctx.lineWidth = 1.2;
          ctx.stroke();
        }
      }

      // 6. Draw Local Host Station Core Node
      if (isPlaying) {
        pulseWaveRadius += 0.45 * speedMultiplier;
        if (pulseWaveRadius > 35) pulseWaveRadius = 0;
      }

      // Outward concentric pulse rings
      const pulseAlpha = Math.max(0, 1 - pulseWaveRadius / 35);
      ctx.beginPath();
      ctx.arc(hostPos.x, hostPos.y, pulseWaveRadius, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(219, 39, 119, ${pulseAlpha * 0.8})`;
      ctx.lineWidth = 1.8;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(hostPos.x, hostPos.y, (pulseWaveRadius * 0.5), 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(244, 114, 182, ${pulseAlpha * 0.55})`;
      ctx.lineWidth = 1;
      ctx.stroke();

      // Host Center Beacon
      ctx.beginPath();
      ctx.arc(hostPos.x, hostPos.y, 6, 0, Math.PI * 2);
      ctx.fillStyle = colors.hostCore;
      ctx.shadowColor = colors.hostPulse;
      ctx.shadowBlur = 15;
      ctx.fill();

      ctx.beginPath();
      ctx.arc(hostPos.x, hostPos.y, 2.5, 0, Math.PI * 2);
      ctx.fillStyle = '#ffffff';
      ctx.fill();
      ctx.shadowBlur = 0;

      // Host Node Label Pill
      ctx.fillStyle = isDark ? 'rgba(20, 10, 30, 0.9)' : 'rgba(255, 255, 255, 0.92)';
      ctx.strokeStyle = isDark ? 'rgba(244, 114, 182, 0.55)' : 'rgba(219, 39, 119, 0.45)';
      ctx.lineWidth = 1;
      const labelText = `HOST: ${hostLocation.city}, ${hostLocation.countryCode}`;
      ctx.font = 'bold 9px monospace';
      const textWidth = ctx.measureText(labelText).width;
      const pillW = textWidth + 14;
      const pillH = 16;
      const pillX = hostPos.x - pillW / 2;
      const pillY = hostPos.y + 12;

      ctx.beginPath();
      ctx.roundRect(pillX, pillY, pillW, pillH, 4);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = isDark ? '#f472b6' : '#be185d';
      ctx.fillText(labelText, pillX + 7, pillY + 11);

      animationFrameId = requestAnimationFrame(render);
    };

    render();

    return () => {
      cancelAnimationFrame(animationFrameId);
      window.removeEventListener('resize', updateCanvasSize);
    };
  }, [theme, isPlaying, speedMultiplier, hostLocation, zoom, pan, geoToCanvas]);

  // Mouse interaction: Hover detection & Pan dragging
  const handleMouseDown = (e: React.MouseEvent<HTMLCanvasElement>) => {
    isDraggingRef.current = true;
    dragStartRef.current = { x: e.clientX - pan.x, y: e.clientY - pan.y };
  };

  const handleMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    if (isDraggingRef.current) {
      setPan({
        x: e.clientX - dragStartRef.current.x,
        y: e.clientY - dragStartRef.current.y
      });
      return;
    }

    const rect = canvas.getBoundingClientRect();
    const mouseX = e.clientX - rect.left;
    const mouseY = e.clientY - rect.top;

    // Check hit test against mapped points
    let found: GeoPoint | null = null;
    for (const pt of mappedPoints) {
      const pos = geoToCanvas(pt.lat, pt.lon, rect.width, rect.height);
      const dist = Math.hypot(mouseX - pos.x, mouseY - pos.y);
      if (dist <= 14) {
        found = pt;
        break;
      }
    }

    // Check hit test against host station
    const hostPos = geoToCanvas(hostLocation.latitude, hostLocation.longitude, rect.width, rect.height);
    if (Math.hypot(mouseX - hostPos.x, mouseY - hostPos.y) <= 16) {
      found = {
        id: 'host_node',
        name: `${hostLocation.city}, ${hostLocation.country}`,
        city: hostLocation.city,
        country: hostLocation.country,
        countryCode: hostLocation.countryCode,
        lat: hostLocation.latitude,
        lon: hostLocation.longitude,
        ip: `${hostLocation.ip} (Local Host)`,
        processName: 'IFX EDR Host Station',
        pid: 0,
        protocol: 'Local IP Helper Telemetry',
        isp: hostLocation.isp,
        isSuspicious: false,
        state: 'OPERATIONAL',
        distanceKm: 0,
        estPingMs: 0
      };
    }

    setHoveredPoint(found);
    if (found) {
      setTooltipPos({ x: e.clientX, y: e.clientY });
    } else {
      setTooltipPos(null);
    }
  };

  const handleMouseUp = () => {
    isDraggingRef.current = false;
  };

  const handleWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    e.preventDefault();
    const zoomFactor = e.deltaY < 0 ? 1.15 : 0.88;
    setZoom((prev) => Math.min(Math.max(prev * zoomFactor, 1.0), 4.5));
  };

  const handleResetView = () => {
    setZoom(1.0);
    setPan({ x: 0, y: 0 });
  };

  return (
    <div className="space-y-3 select-none">
      {/* Top Operations HUD & Filter Controls */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 shadow-xs dark:shadow-xl transition-colors">
        <div className="flex items-center space-x-3">
          <div className="flex items-center space-x-2">
            <span className="relative flex h-2.5 w-2.5">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-pink-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-pink-500"></span>
            </span>
            <span className="text-xs font-mono font-bold uppercase tracking-wider text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
              <Globe className="w-3.5 h-3.5 text-pink-600 dark:text-pink-400" />
              Global Threat & Socket Radar
            </span>
          </div>

          <div className="h-4 w-px bg-slate-200 dark:bg-slate-800 hidden sm:block" />

          {/* Quick Filter Buttons */}
          <div className="flex items-center space-x-1 bg-slate-50 dark:bg-slate-950 p-1 rounded-xl border border-slate-200 dark:border-slate-800 text-[11px] font-mono">
            <button
              onClick={() => setFilterType('all')}
              className={`px-2.5 py-1 rounded-lg transition ${
                filterType === 'all'
                  ? 'bg-white dark:bg-slate-800 font-bold text-slate-900 dark:text-slate-100 shadow-2xs'
                  : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              All Egress ({mappedPoints.length}{remoteSockets.length > mappedPoints.length ? ` / ${remoteSockets.length}` : ''})
            </button>
            <button
              onClick={() => setFilterType('established')}
              className={`px-2.5 py-1 rounded-lg transition ${
                filterType === 'established'
                  ? 'bg-emerald-50 dark:bg-emerald-500/20 font-bold text-emerald-700 dark:text-emerald-400 border border-emerald-300 dark:border-emerald-500/40 shadow-2xs'
                  : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Established ({mappedPoints.filter((p) => p.state === 'ESTABLISHED').length})
            </button>
            <button
              onClick={() => setFilterType('suspicious')}
              className={`px-2.5 py-1 rounded-lg transition ${
                filterType === 'suspicious'
                  ? 'bg-rose-50 dark:bg-rose-500/20 font-bold text-rose-700 dark:text-rose-400 border border-rose-300 dark:border-rose-500/40 shadow-2xs'
                  : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Suspicious ({mappedPoints.filter((p) => p.isSuspicious).length})
            </button>
          </div>
        </div>

        {/* Right HUD Controls: Speed, Zoom, Pause */}
        <div className="flex items-center space-x-2 text-xs font-mono">
          {/* Zoom Controls */}
          <div className="flex items-center space-x-1 bg-slate-100 dark:bg-slate-800 px-1 py-0.5 rounded-lg border border-slate-200 dark:border-slate-700">
            <button
              onClick={() => setZoom((z) => Math.min(z * 1.25, 4.5))}
              className="p-1 hover:text-cyan-600 dark:hover:text-cyan-400"
              title="Zoom In"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <span className="text-[10px] font-bold px-1">{zoom.toFixed(1)}x</span>
            <button
              onClick={() => setZoom((z) => Math.max(z * 0.8, 1.0))}
              className="p-1 hover:text-cyan-600 dark:hover:text-cyan-400"
              title="Zoom Out"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <button
              onClick={handleResetView}
              className="p-1 hover:text-rose-600 dark:hover:text-rose-400 ml-0.5"
              title="Reset Zoom & Pan"
            >
              <RotateCcw className="w-3 h-3" />
            </button>
          </div>

          {/* Speed Selector */}
          <div className="flex items-center space-x-1 bg-slate-100 dark:bg-slate-800 px-1 py-0.5 rounded-lg border border-slate-200 dark:border-slate-700 text-[10px]">
            {[0.5, 1.0, 2.0].map((s) => (
              <button
                key={s}
                onClick={() => setSpeedMultiplier(s)}
                className={`px-1.5 py-0.5 rounded ${
                  speedMultiplier === s
                    ? 'bg-pink-600 text-white font-bold'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
              >
                {s}x
              </button>
            ))}
          </div>

          {/* Animation Play/Pause */}
          <button
            onClick={() => setIsPlaying(!isPlaying)}
            className={`flex items-center space-x-1 px-2.5 py-1 rounded-lg border font-bold transition ${
              isPlaying
                ? 'bg-amber-50 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400 border-amber-300 dark:border-amber-500/30'
                : 'bg-emerald-50 dark:bg-emerald-500/20 text-emerald-700 dark:text-emerald-400 border-emerald-300 dark:border-emerald-500/30'
            }`}
          >
            {isPlaying ? <Pause className="w-3 h-3" /> : <Play className="w-3 h-3" />}
            <span>{isPlaying ? 'Live Pulse' : 'Frozen'}</span>
          </button>

          {onRefresh && (
            <button
              onClick={handleManualRefresh}
              className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-500 transition"
              title="Refresh Sockets & Host Location"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Main 60 FPS HTML5 Canvas Container */}
      <div className="relative w-full h-[540px] bg-slate-950 rounded-2xl overflow-hidden border border-slate-200/90 dark:border-slate-800 shadow-xl cursor-crosshair">
        <canvas
          ref={canvasRef}
          onMouseDown={handleMouseDown}
          onMouseMove={handleMouseMove}
          onMouseUp={handleMouseUp}
          onWheel={handleWheel}
          className="w-full h-full block"
        />

        {mappedPoints.length === 0 && (
          <div className="absolute top-3 left-3 max-w-md px-3.5 py-2.5 rounded-xl bg-slate-900/90 border border-slate-700/80 text-slate-300 text-[11px] font-mono shadow-lg space-y-2">
            <div>
              <div className="font-bold text-cyan-400">No Geolocated External Sockets Plotted</div>
              <div className="text-[10px] text-slate-300 mt-0.5 leading-relaxed">
                {remoteSockets.length > 0
                  ? `${remoteSockets.length} external socket(s) active. Resolving IP locations...`
                  : 'No active external sockets match the current filter.'}
              </div>
            </div>
            {remoteSockets.length > 0 && (
              <div className="flex items-center gap-2 pt-0.5">
                <button
                  type="button"
                  onClick={handleManualRefresh}
                  className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-cyan-500/40 text-[10px] font-bold transition"
                >
                  Refresh Now
                </button>
              </div>
            )}
          </div>
        )}

        {/* Interactive Floating Hover Tooltip HUD */}
        {hoveredPoint && tooltipPos && (
          <div
            className="fixed z-[90] pointer-events-none bg-[#160b21]/95 text-white border border-pink-500/50 rounded-xl p-3.5 shadow-2xl text-xs font-mono max-w-sm space-y-2 transition-transform duration-75"
            style={{
              left: `${Math.min(tooltipPos.x + 16, window.innerWidth - 360)}px`,
              top: `${Math.min(tooltipPos.y + 16, window.innerHeight - 240)}px`,
            }}
          >
            <div className="flex items-center justify-between border-b border-slate-700/80 pb-1.5">
              <div className="flex items-center space-x-2">
                <span className="text-base">📍</span>
                <div>
                  <div className="font-bold text-cyan-300 text-xs">{hoveredPoint.name}</div>
                  <div className="text-[10px] text-slate-400">{hoveredPoint.isp}</div>
                </div>
              </div>
              <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                hoveredPoint.isSuspicious ? 'bg-rose-500/20 text-rose-400 border border-rose-500/40' : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40'
              }`}>
                {hoveredPoint.countryCode}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] text-slate-300">
              <div>
                <span className="text-slate-400 text-[10px]">Process:</span>
                <div className="font-bold text-white truncate">{hoveredPoint.processName}</div>
              </div>
              <div>
                <span className="text-slate-400 text-[10px]">PID:</span>
                <div className="font-bold text-white">{hoveredPoint.pid || 'Kernel'}</div>
              </div>
              <div className="col-span-2">
                <span className="text-slate-400 text-[10px]">Remote Endpoint:</span>
                <div className="font-mono text-cyan-400 font-bold">{hoveredPoint.ip}</div>
              </div>
              <div>
                <span className="text-slate-400 text-[10px]">Distance from Host:</span>
                <div className="text-emerald-400 font-bold">{hoveredPoint.distanceKm.toLocaleString()} km</div>
              </div>
              <div>
                <span className="text-slate-400 text-[10px]">Est. Fiber RTT:</span>
                <div className="text-cyan-300 font-bold">~{hoveredPoint.estPingMs} ms</div>
              </div>
            </div>

            <div className="flex items-center justify-between pt-1 border-t border-slate-800 text-[10px] text-slate-400">
              <span>Protocol: {hoveredPoint.protocol}</span>
              <span className="text-emerald-400 font-bold uppercase">{hoveredPoint.state}</span>
            </div>
          </div>
        )}
      </div>

      {/* Bottom Live Global Traffic Stream Ticker */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-2xl p-3.5 shadow-xs dark:shadow-xl transition-colors space-y-2">
        <div className="flex items-center justify-between text-xs font-mono">
          <div className="flex items-center space-x-2 font-bold text-slate-800 dark:text-slate-200">
            <Activity className="w-3.5 h-3.5 text-rose-500" />
            <span>REAL-TIME HOST EGRESS STREAM</span>
            <span className="text-[10px] text-slate-400 font-normal">
              (Live Win32 IP Helper socket telemetry with automatic GeoIP mapping)
            </span>
          </div>
          <span className="text-[10px] text-slate-400 font-bold">
            {mappedPoints.length > 0
              ? `${mappedPoints.length} Plotted Socket${mappedPoints.length === 1 ? '' : 's'}`
              : `${remoteSockets.length} Unmapped External Socket${remoteSockets.length === 1 ? '' : 's'}`}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5 max-h-36 overflow-y-auto pr-1">
          {mappedPoints.length > 0
            ? mappedPoints.slice(0, 12).map((pt) => (
                <div
                  key={pt.id}
                  className={`p-2 rounded-xl border transition-all text-xs font-mono flex items-center justify-between ${
                    pt.isSuspicious
                      ? 'bg-rose-50/60 dark:bg-rose-500/10 border-rose-300 dark:border-rose-500/30'
                      : 'bg-slate-50/80 dark:bg-slate-800/60 border-slate-200/80 dark:border-slate-800 hover:border-cyan-400/50'
                  }`}
                >
                  <div className="truncate mr-2">
                    <div className="flex items-center space-x-1.5">
                      <ArrowUpRight className={`w-3 h-3 shrink-0 ${pt.isSuspicious ? 'text-rose-500' : 'text-cyan-500'}`} />
                      <span className="font-bold text-slate-900 dark:text-slate-100 truncate">
                        {pt.processName}
                      </span>
                      <span className="text-[10px] text-slate-400">({pt.pid})</span>
                    </div>
                    <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                      {pt.city}, {pt.country} • {pt.ip}
                    </div>
                  </div>

                  <div className="text-right shrink-0">
                    <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-slate-200/80 dark:bg-slate-700 text-slate-700 dark:text-slate-300">
                      {pt.countryCode}
                    </span>
                    <div className="text-[9px] text-cyan-600 dark:text-cyan-400 font-bold mt-1">
                      ~{pt.estPingMs}ms
                    </div>
                  </div>
                </div>
              ))
            : remoteSockets.slice(0, 12).map((sock, idx) => (
                <div
                  key={`unmapped_${idx}_${sock.pid}_${sock.remoteEndpoint}`}
                  className={`p-2 rounded-xl border transition-all text-xs font-mono flex items-center justify-between ${
                    sock.isSuspicious
                      ? 'bg-rose-50/60 dark:bg-rose-500/10 border-rose-300 dark:border-rose-500/30'
                      : 'bg-slate-50/80 dark:bg-slate-800/60 border-slate-200/80 dark:border-slate-800'
                  }`}
                >
                  <div className="truncate mr-2">
                    <div className="flex items-center space-x-1.5">
                      <ArrowUpRight className={`w-3 h-3 shrink-0 ${sock.isSuspicious ? 'text-rose-500' : 'text-slate-400'}`} />
                      <span className="font-bold text-slate-900 dark:text-slate-100 truncate">
                        {sock.processName}
                      </span>
                      <span className="text-[10px] text-slate-400">({sock.pid})</span>
                    </div>
                    <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                      {sock.remoteEndpoint} • {sock.isp || 'Resolving...'}
                    </div>
                  </div>

                  <div className="text-right shrink-0">
                    <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-slate-200/80 dark:bg-slate-700 text-slate-600 dark:text-slate-300">
                      {sock.countryCode || 'EXT'}
                    </span>
                    <div className="text-[9px] text-slate-400 mt-1">
                      {sock.state || sock.protocol}
                    </div>
                  </div>
                </div>
              ))}
        </div>
      </div>
    </div>
  );
};
