import React, { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { X, Download, ExternalLink } from 'lucide-react';
import { fetchAuthenticatedMediaBlobUrl } from '../../services/api';

interface LightboxModalProps {
  isOpen: boolean;
  onClose: () => void;
  imageUrl: string;
  title: string;
  subtitle: string;
}

export const LightboxModal: React.FC<LightboxModalProps> = ({
  isOpen,
  onClose,
  imageUrl,
  title,
  subtitle
}) => {
  const [resolvedUrl, setResolvedUrl] = useState<string>(imageUrl);

  useEffect(() => {
    if (!isOpen) return;
    if (imageUrl.startsWith('blob:') || imageUrl.startsWith('data:')) {
      setResolvedUrl(imageUrl);
      return;
    }

    let cancelled = false;
    let objectUrl: string | null = null;
    const controller = new AbortController();

    fetchAuthenticatedMediaBlobUrl(imageUrl, controller.signal)
      .then((blobUrl) => {
        if (cancelled) {
          URL.revokeObjectURL(blobUrl);
          return;
        }
        objectUrl = blobUrl;
        setResolvedUrl(blobUrl);
      })
      .catch(() => {});

    return () => {
      cancelled = true;
      controller.abort();
      if (objectUrl) {
        URL.revokeObjectURL(objectUrl);
      }
    };
  }, [isOpen, imageUrl]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    if (isOpen) {
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  return createPortal(
    <div
      onClick={onClose}
      className="fixed inset-0 z-[100] flex items-center justify-center bg-slate-950/75 p-4"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="relative max-w-5xl w-full bg-white dark:bg-[#190d26] border border-pink-200 dark:border-pink-500/35 rounded-2xl overflow-hidden shadow-2xl flex flex-col max-h-[90vh] transition-colors duration-200"
      >
        {/* Header */}
        <div className="p-4 border-b border-pink-100 dark:border-pink-500/20 flex items-center justify-between gap-3 bg-pink-50/70 dark:bg-[#13091d] shrink-0">
          <div className="min-w-0 flex-1">
            <h3 className="text-sm font-bold text-slate-900 dark:text-pink-50 truncate" title={title}>
              {title}
            </h3>
            <p className="text-xs text-pink-900/55 dark:text-pink-200/60 font-mono truncate" title={subtitle}>{subtitle}</p>
          </div>
          <div className="flex items-center space-x-2 shrink-0">
            <a
              href={resolvedUrl}
              target="_blank"
              rel="noreferrer"
              className="p-1.5 text-slate-600 dark:text-pink-200/80 hover:text-pink-700 dark:hover:text-white bg-white dark:bg-[#241236] rounded-xl border border-pink-200 dark:border-pink-500/30 shadow-sm"
              title="Open full size"
            >
              <ExternalLink className="w-4 h-4" />
            </a>
            <a
              href={resolvedUrl}
              download
              className="p-1.5 text-slate-600 dark:text-pink-200/80 hover:text-pink-700 dark:hover:text-white bg-white dark:bg-[#241236] rounded-xl border border-pink-200 dark:border-pink-500/30 shadow-sm"
              title="Download image"
            >
              <Download className="w-4 h-4" />
            </a>
            <button
              onClick={onClose}
              className="p-1.5 text-slate-600 dark:text-pink-200/80 hover:text-pink-700 dark:hover:text-white bg-white dark:bg-[#241236] rounded-xl border border-pink-200 dark:border-pink-500/30 shadow-sm"
              title="Close (Esc)"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Image Content */}
        <div className="p-4 flex-1 flex items-center justify-center overflow-auto bg-pink-50/40 dark:bg-[#0f0718]">
          <img
            src={resolvedUrl}
            alt={title}
            className="max-h-[75vh] w-auto object-contain rounded-xl border border-pink-200 dark:border-pink-500/25 shadow-md"
          />
        </div>
      </div>
    </div>,
    document.body
  );
};
