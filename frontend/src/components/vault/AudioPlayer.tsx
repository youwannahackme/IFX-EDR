import React, { useRef, useState, useEffect } from 'react';
import { Play, Pause, Volume2, VolumeX, Download, Radio, Lock } from 'lucide-react';
import { useTheme } from '../../context/ThemeContext';
import { fetchAuthenticatedMediaBlobUrl } from '../../services/api';

interface AudioPlayerProps {
  audioUrl: string;
  audioStatus: string;
  durationSeconds: number;
}

export const AudioPlayer: React.FC<AudioPlayerProps> = ({
  audioUrl,
  audioStatus,
  durationSeconds
}) => {
  const { theme } = useTheme();
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [isPlaying, setIsPlaying] = useState(false);
  const [currentTime, setCurrentTime] = useState(0);
  const [totalDuration, setTotalDuration] = useState(durationSeconds);
  const [isMuted, setIsMuted] = useState(false);
  const [hasError, setHasError] = useState(false);
  const [resolvedAudioSrc, setResolvedAudioSrc] = useState<string>('');

  useEffect(() => {
    if (audioStatus === 'Recording' || audioStatus === 'Disabled' || audioStatus === 'Failed') {
      return;
    }

    let cancelled = false;
    let createdBlobUrl: string | null = null;
    const controller = new AbortController();
    setHasError(false);

    fetchAuthenticatedMediaBlobUrl(audioUrl, controller.signal)
      .then((blobUrl) => {
        if (cancelled) {
          URL.revokeObjectURL(blobUrl);
          return;
        }
        createdBlobUrl = blobUrl;
        setResolvedAudioSrc(blobUrl);
      })
      .catch(() => {
        if (!cancelled) {
          setHasError(true);
        }
      });

    return () => {
      cancelled = true;
      controller.abort();
      if (createdBlobUrl) {
        URL.revokeObjectURL(createdBlobUrl);
      }
    };
  }, [audioUrl, audioStatus]);

  useEffect(() => {
    const audio = audioRef.current;
    if (!audio || !resolvedAudioSrc) return;

    const onTimeUpdate = () => setCurrentTime(audio.currentTime);
    const onLoadedMetadata = () => {
      if (audio.duration && !isNaN(audio.duration) && isFinite(audio.duration)) {
        setTotalDuration(audio.duration);
      }
    };
    const onEnded = () => {
      setIsPlaying(false);
      setCurrentTime(0);
    };
    const onError = () => {
      setHasError(true);
      setIsPlaying(false);
    };

    audio.addEventListener('timeupdate', onTimeUpdate);
    audio.addEventListener('loadedmetadata', onLoadedMetadata);
    audio.addEventListener('ended', onEnded);
    audio.addEventListener('error', onError);

    return () => {
      audio.removeEventListener('timeupdate', onTimeUpdate);
      audio.removeEventListener('loadedmetadata', onLoadedMetadata);
      audio.removeEventListener('ended', onEnded);
      audio.removeEventListener('error', onError);
    };
  }, [resolvedAudioSrc]);

  // Canvas waveform visualizer
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animId: number;
    const isDark = theme === 'dark';
    const barCount = 48;

    const draw = () => {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      const width = canvas.width;
      const height = canvas.height;
      const barWidth = width / barCount - 2;

      for (let i = 0; i < barCount; i++) {
        const progress = totalDuration > 0 ? currentTime / totalDuration : 0;
        const barProgress = i / barCount;
        const isPast = barProgress <= progress;

        // Generate synthetic waveform height with subtle animation if playing
        const baseHeight = Math.sin((i / barCount) * Math.PI) * 0.7 + 0.3;
        const jitter = isPlaying ? Math.sin(Date.now() / 150 + i * 0.8) * 0.25 : 0;
        const barH = Math.max(4, Math.min(height - 4, (baseHeight + jitter) * (height - 8)));

        const x = i * (barWidth + 2);
        const y = (height - barH) / 2;

        if (isPast) {
          ctx.fillStyle = '#e11d48'; // vibrant rose
        } else {
          ctx.fillStyle = isDark ? '#334155' : '#cbd5e1'; // slate-700 / slate-300
        }

        ctx.beginPath();
        ctx.roundRect ? ctx.roundRect(x, y, barWidth, barH, 2) : ctx.rect(x, y, barWidth, barH);
        ctx.fill();
      }

      if (isPlaying) {
        animId = requestAnimationFrame(draw);
      }
    };

    draw();

    return () => {
      if (animId) cancelAnimationFrame(animId);
    };
  }, [isPlaying, currentTime, totalDuration, theme]);

  const togglePlay = () => {
    if (!audioRef.current) return;
    if (isPlaying) {
      audioRef.current.pause();
      setIsPlaying(false);
    } else {
      audioRef.current.play().then(() => setIsPlaying(true)).catch(() => setHasError(true));
    }
  };

  const handleSeek = (e: React.ChangeEvent<HTMLInputElement>) => {
    const target = parseFloat(e.target.value);
    if (audioRef.current) {
      audioRef.current.currentTime = target;
      setCurrentTime(target);
    }
  };

  const toggleMute = () => {
    if (!audioRef.current) return;
    audioRef.current.muted = !isMuted;
    setIsMuted(!isMuted);
  };

  const formatTime = (secs: number) => {
    const m = Math.floor(secs / 60);
    const s = Math.floor(secs % 60);
    return `${m.toString().padStart(2, '0')}:${s.toString().padStart(2, '0')}`;
  };

  if (audioStatus === 'Recording') {
    return (
      <div className="flex items-center space-x-3 px-4 py-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-xs font-mono text-rose-700 dark:text-rose-400">
        <Radio className="w-4 h-4 text-rose-600 dark:text-rose-500 animate-pulse" />
        <span className="font-bold">🎙️ Silent local ambient audio capture in progress ({durationSeconds}s)...</span>
      </div>
    );
  }

  if (audioStatus === 'Disabled') {
    return (
      <div className="text-xs font-mono text-slate-500 dark:text-slate-400 bg-slate-100 dark:bg-slate-950/60 p-3 rounded-xl border border-slate-200 dark:border-slate-800">
        🎙️ Local Audio Capture: Disabled or not recorded for this execution.
      </div>
    );
  }

  if (audioStatus === 'Failed' || hasError) {
    return (
      <div className="text-xs font-mono text-slate-500 dark:text-slate-400 bg-slate-100 dark:bg-slate-950/60 p-3 rounded-xl border border-slate-200 dark:border-slate-800">
        🎙️ Local Audio Vault: Audio file was not recorded or microphone unavailable.
      </div>
    );
  }

  return (
    <div className="bg-slate-50 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5 flex flex-col space-y-2.5 transition-colors duration-200">
      <audio ref={audioRef} src={resolvedAudioSrc || undefined} preload="metadata" />

      {/* Waveform Canvas */}
      <div className="w-full h-10 px-1 flex items-center justify-center">
        <canvas
          ref={canvasRef}
          width={500}
          height={36}
          className="w-full h-full cursor-pointer"
          onClick={togglePlay}
        />
      </div>

      {/* Top Controls Bar */}
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <button
            onClick={togglePlay}
            className="p-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white shadow-xs transition"
            title={isPlaying ? 'Pause' : 'Play locally recorded audio'}
          >
            {isPlaying ? <Pause className="w-4 h-4 fill-white" /> : <Play className="w-4 h-4 fill-white" />}
          </button>

          <span className="text-xs font-mono font-bold text-slate-800 dark:text-slate-200">
            {formatTime(currentTime)} / {formatTime(totalDuration)}
          </span>
        </div>

        <div className="flex items-center space-x-2">
          <button
            onClick={toggleMute}
            className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200 transition"
            title={isMuted ? 'Unmute' : 'Mute'}
          >
            {isMuted ? <VolumeX className="w-4 h-4 text-rose-500" /> : <Volume2 className="w-4 h-4" />}
          </button>

          <a
            href={resolvedAudioSrc || '#'}
            download="ambient_audio.wav"
            className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200 transition"
            title="Download local WAV file"
          >
            <Download className="w-4 h-4" />
          </a>
        </div>
      </div>

      {/* Scrubber Bar */}
      <div className="relative flex items-center">
        <input
          type="range"
          min="0"
          max={totalDuration || 100}
          step="0.1"
          value={currentTime}
          onChange={handleSeek}
          className="w-full h-1.5 bg-slate-200 dark:bg-slate-800 rounded-lg appearance-none cursor-pointer accent-rose-600"
        />
      </div>

      <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 dark:text-slate-400 pt-0.5">
        <span className="flex items-center gap-1 text-emerald-700 dark:text-emerald-400 font-semibold">
          <Lock className="w-3 h-3" />
          STRICT LOCAL PRIVACY: Stored only in Vault
        </span>
        <span>HTTP 206 Partial Content Stream</span>
      </div>
    </div>
  );
};
