import React, { useEffect, useState } from 'react';
import { ChevronDown, FolderPlus, X } from 'lucide-react';
import type { InvestigationPriority } from '../../types/soc';
import type { CreateInvestigationInput } from '../../utils/investigationStorage';

interface CreateInvestigationModalProps {
  open: boolean;
  onClose: () => void;
  onCreate: (input: CreateInvestigationInput) => void;
}

export const CreateInvestigationModal: React.FC<
  CreateInvestigationModalProps
> = ({ open, onClose, onCreate }) => {
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [priority, setPriority] = useState<InvestigationPriority>('medium');
  const [endpointsText, setEndpointsText] = useState('');
  const [initialNote, setInitialNote] = useState('');

  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        onClose();
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [onClose, open]);

  if (!open) {
    return null;
  }

  const handleSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    if (!title.trim()) return;

    const manualEndpoints = endpointsText
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);

    onCreate({
      title: title.trim(),
      description: description.trim(),
      priority,
      manualEndpoints,
      initialNote: initialNote.trim() || undefined,
    });

    setTitle('');
    setDescription('');
    setPriority('medium');
    setEndpointsText('');
    setInitialNote('');
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="create-inv-modal-title"
    >
      <div
        className="fixed inset-0 bg-black/75 backdrop-blur-[2px]"
        onClick={onClose}
        aria-hidden="true"
      />

      <div className="soc-card relative z-10 w-full max-w-lg border-[#25362e] bg-[#0c1210] p-5 sm:p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-[#1b2722] pb-3.5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-emerald-500/30 bg-[#10281d] text-emerald-400">
              <FolderPlus className="h-4 w-4" />
            </div>
            <div>
              <h2
                id="create-inv-modal-title"
                className="text-[15.5px] font-bold text-white"
              >
                New Security Investigation
              </h2>
              <p className="text-[11.5px] text-[#7f8e88]">
                Saved locally in this browser (versioned storage)
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close new investigation modal"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#1f2d27] bg-[#121a16] text-[#8f9e98] hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-3.5">
          <div>
            <label
              htmlFor="create-inv-title"
              className="block text-[12px] font-medium text-[#cfd9d5]"
            >
              Title *
            </label>
            <input
              id="create-inv-title"
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. Repeated CAPI2 errors or logon anomaly triage"
              className="mt-1 h-9 w-full rounded-lg border border-[#1f2d27] bg-[#111815] px-3 text-[12.5px] text-white placeholder-[#687771] focus:border-emerald-500/60 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="create-inv-description"
              className="block text-[12px] font-medium text-[#cfd9d5]"
            >
              Description / Triage Hypothesis
            </label>
            <textarea
              id="create-inv-description"
              rows={3}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe the scope of the review without assuming confirmed compromise..."
              className="mt-1 w-full rounded-lg border border-[#1f2d27] bg-[#111815] px-3 py-2 text-[12.5px] text-[#e3ebe7] placeholder-[#687771] focus:border-emerald-500/60 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="create-inv-priority"
                className="block text-[12px] font-medium text-[#cfd9d5]"
              >
                Priority
              </label>
              <div className="relative mt-1">
                <select
                  id="create-inv-priority"
                  name="priority"
                  value={priority}
                  onChange={(e) =>
                    setPriority(e.target.value as InvestigationPriority)
                  }
                  className="soc-select bg-[#111815] text-white"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
                <ChevronDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#7f8e88]" />
              </div>
            </div>

            <div>
              <label
                htmlFor="create-inv-endpoints"
                className="block text-[12px] font-medium text-[#cfd9d5]"
              >
                Endpoints (optional, comma-separated)
              </label>
              <input
                id="create-inv-endpoints"
                type="text"
                value={endpointsText}
                onChange={(e) => setEndpointsText(e.target.value)}
                placeholder="e.g. NEXUS-WS01, NEXUS-WIN01"
                className="mt-1 h-9 w-full rounded-lg border border-[#1f2d27] bg-[#111815] px-3 font-mono text-[12px] text-white placeholder-[#687771] focus:border-emerald-500/60 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="create-inv-note"
              className="block text-[12px] font-medium text-[#cfd9d5]"
            >
              Initial Analyst Observation (optional)
            </label>
            <textarea
              id="create-inv-note"
              rows={2}
              value={initialNote}
              onChange={(e) => setInitialNote(e.target.value)}
              placeholder="Initial triage context entered by analyst..."
              className="mt-1 w-full rounded-lg border border-[#1f2d27] bg-[#111815] px-3 py-2 text-[12.5px] text-[#e3ebe7] placeholder-[#687771] focus:border-emerald-500/60 focus:outline-none"
            />
          </div>

          <div className="flex justify-end gap-2.5 border-t border-[#1b2722] pt-3.5">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-[#24342d] bg-[#121a16] px-3.5 py-2 text-[12px] font-medium text-[#b4c0bb] hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="rounded-lg border border-[#245940] bg-[#163a29] px-4 py-2 text-[12px] font-medium text-white hover:bg-[#1b4632]"
            >
              Create Investigation
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
