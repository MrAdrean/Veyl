import { useState, type FormEvent } from 'react';

interface AdminKeyModalProps {
  error?: string;
  onSubmit: (key: string) => void;
}

export function AdminKeyModal({ error, onSubmit }: AdminKeyModalProps) {
  const [key, setKey] = useState('');

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!key.trim()) return;
    onSubmit(key.trim());
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
      <div className="w-full max-w-sm rounded-lg border border-neutral-800 bg-[#111113] p-5 shadow-2xl">
        <h2 className="text-sm font-medium text-neutral-100">Admin key required</h2>
        <p className="mt-1 text-xs text-neutral-400">
          Enter <code className="text-neutral-300">VEYL_ADMIN_KEY</code> to access the API.
        </p>

        <form onSubmit={handleSubmit} className="mt-4 space-y-3">
          <input
            type="password"
            autoFocus
            value={key}
            onChange={(e) => setKey(e.target.value)}
            placeholder="Admin key"
            className="w-full rounded-md border border-neutral-800 bg-[#0a0a0b] px-3 py-2 font-mono text-xs text-neutral-100 placeholder-neutral-600 focus:border-neutral-600 focus:outline-none"
          />

          {error && <p className="text-xs text-rose-400">{error}</p>}

          <button
            type="submit"
            className="w-full rounded-md bg-neutral-100 px-3 py-2 text-xs font-medium text-neutral-950 transition hover:bg-white"
          >
            Continue
          </button>
        </form>
      </div>
    </div>
  );
}
