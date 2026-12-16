import React, { useEffect, useState } from 'react';
import { Download, ShieldCheck, ArrowLeft, Cpu } from 'lucide-react';
import { apiFetch, solveAltchaPow } from '../api';

interface Props {
  prekeyedToken?: string;
  onBackToLogin?: () => void;
}

interface DownloadMeta {
  enabled: boolean;
  branding: { app_name: string; tagline: string; logo_url: string };
  require_altcha_pow: boolean;
  require_turnstile: boolean;
  turnstile_site_key: string;
  require_access_pin: boolean;
  available_slots: { os: string; arch: string; version: string; sha256: string; signed_pe: boolean }[];
}

export const PublicDownloadPage: React.FC<Props> = ({ prekeyedToken, onBackToLogin }) => {
  const [meta, setMeta] = useState<DownloadMeta | null>(null);
  const [pin, setPin] = useState('');
  const [busyOs, setBusyOs] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<DownloadMeta>('/public/download/meta')
      .then(setMeta)
      .catch((e) => setError(e.message));
  }, []);

  const targets = [
    { os: 'windows', arch: 'amd64', label: 'Windows (64-bit)', ext: '.exe / .ps1' },
    { os: 'linux', arch: 'amd64', label: 'Linux (x86_64)', ext: '.deb / .sh' },
    { os: 'linux', arch: 'arm64', label: 'Linux (ARM64)', ext: '.deb / .sh' },
    { os: 'macos', arch: 'universal', label: 'macOS (Universal)', ext: '.pkg / .sh' }
  ];

  async function startDownload(os: string, arch: string) {
    setError(null);
    setBusyOs(`${os}/${arch}`);
    try {
      if (prekeyedToken) {
        window.location.href = `/api/public/download/prekeyed/${encodeURIComponent(prekeyedToken)}/${os}/${arch}`;
        return;
      }
      let altchaPayload = undefined;
      if (meta?.require_altcha_pow) {
        const ch = await apiFetch<any>('/public/download/pow-challenge');
        altchaPayload = await solveAltchaPow(ch);
      }
      const auth = await apiFetch<{ ticket: string }>('/public/download/authorize', {
        method: 'POST',
        body: JSON.stringify({
          altcha: altchaPayload,
          access_pin: meta?.require_access_pin ? pin : undefined
        })
      });
      window.location.href = `/api/public/download/file/${os}/${arch}?ticket=${encodeURIComponent(auth.ticket)}`;
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusyOs(null);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center p-6">
      <div className="tb-glass rounded-2xl max-w-3xl w-full p-8 shadow-2xl">
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center gap-3">
            <img src={meta?.branding.logo_url || '/branding/logo.png'} alt="Logo" className="w-12 h-12 object-contain" />
            <div>
              <h1 className="text-2xl font-bold">{meta?.branding.app_name || 'Turnbuckle'} Endpoint Downloads</h1>
              <p className="text-xs opacity-75">
                {prekeyedToken
                  ? 'Pre-keyed deployment package (zero tunnel access until user/admin activation)'
                  : 'Generic branded installer — zero tenant secrets embedded; sign in after installation'}
              </p>
            </div>
          </div>
          {onBackToLogin && (
            <button onClick={onBackToLogin} className="text-xs flex items-center gap-1 opacity-75 hover:opacity-100">
              <ArrowLeft className="w-4 h-4" /> Sign In
            </button>
          )}
        </div>

        {error && <div className="mb-4 p-3 rounded-lg bg-red-500/15 border border-red-500/40 text-red-400 text-sm">{error}</div>}

        {meta && !meta.enabled && !prekeyedToken ? (
          <div className="p-6 rounded-xl border border-amber-500/40 bg-amber-500/10 text-sm">
            Public downloads are disabled by the administrator. Request a pre-keyed enrollment link from your IT team.
          </div>
        ) : (
          <div className="space-y-6">
            {!prekeyedToken && meta?.require_access_pin && (
              <div>
                <label className="block text-xs font-medium mb-1">Organization Download Access PIN</label>
                <input className="tb-input max-w-xs" type="password" value={pin} onChange={(e) => setPin(e.target.value)} placeholder="Enter PIN" />
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              {targets.map((t) => {
                const slot = meta?.available_slots.find((s) => s.os === t.os && s.arch === t.arch);
                const key = `${t.os}/${t.arch}`;
                return (
                  <div key={key} className="p-5 rounded-xl border border-slate-500/20 flex flex-col justify-between gap-4">
                    <div>
                      <div className="flex items-center justify-between">
                        <div className="font-semibold flex items-center gap-2"><Cpu className="w-4 h-4 text-sky-400" /> {t.label}</div>
                        <span className="text-[11px] px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-400">{slot ? `v${slot.version}` : 'Bootstrap'}</span>
                      </div>
                      {slot?.signed_pe && (
                        <div className="text-xs text-emerald-400 flex items-center gap-1 mt-1.5">
                          <ShieldCheck className="w-3.5 h-3.5" /> EV Authenticode Signed
                        </div>
                      )}
                      {slot?.sha256 && (
                        <div className="text-[10px] font-mono opacity-60 mt-2 truncate" title={slot.sha256}>
                          SHA256: {slot.sha256}
                        </div>
                      )}
                    </div>
                    <button
                      onClick={() => startDownload(t.os, t.arch)}
                      disabled={busyOs === key}
                      className="w-full py-2 rounded-lg tb-btn-primary text-sm font-medium flex items-center justify-center gap-2"
                    >
                      <Download className="w-4 h-4" />
                      {busyOs === key ? 'Verifying & Preparing...' : `Download (${t.ext})`}
                    </button>
                  </div>
                );
              })}
            </div>

            {!prekeyedToken && meta?.require_altcha_pow && (
              <p className="text-xs opacity-65 flex items-center gap-1.5">
                <ShieldCheck className="w-4 h-4 text-emerald-400" /> Protected by self-hosted Proof-of-Work & rate limiting (zero third-party tracking).
              </p>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
