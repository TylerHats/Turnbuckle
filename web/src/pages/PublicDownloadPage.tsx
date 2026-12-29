import React, { useEffect, useRef, useState } from 'react';
import {
  Download, ShieldCheck, ArrowLeft, Cpu, CheckCircle2, Sparkles, Copy, Check
} from 'lucide-react';
import { apiFetch, solveAltchaPow } from '../api';

interface Props {
  prekeyedToken?: string;
  backLabel?: string;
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

type TargetKey = 'windows/amd64' | 'macos/universal' | 'linux/amd64' | 'linux/arm64';

interface DownloadTarget {
  os: string;
  arch: string;
  key: TargetKey;
  label: string;
  ctaLabel: string;
  subtitle: string;
}

const TARGETS: DownloadTarget[] = [
  {
    os: 'windows',
    arch: 'amd64',
    key: 'windows/amd64',
    label: 'Windows (64-bit)',
    ctaLabel: 'Download for Windows',
    subtitle: 'Windows 10 & 11 desktop client'
  },
  {
    os: 'macos',
    arch: 'universal',
    key: 'macos/universal',
    label: 'macOS (Universal)',
    ctaLabel: 'Download for macOS',
    subtitle: 'Apple Silicon & Intel Macs'
  },
  {
    os: 'linux',
    arch: 'amd64',
    key: 'linux/amd64',
    label: 'Linux (x86_64)',
    ctaLabel: 'Download for Linux',
    subtitle: 'Debian, Ubuntu, Fedora & Arch'
  },
  {
    os: 'linux',
    arch: 'arm64',
    key: 'linux/arm64',
    label: 'Linux (ARM64)',
    ctaLabel: 'Download for Linux ARM64',
    subtitle: 'Raspberry Pi & ARM servers'
  }
];

async function detectClientTarget(): Promise<TargetKey | null> {
  const uaData = (navigator as any).userAgentData;
  let platform = (uaData?.platform || navigator.platform || '').toLowerCase();
  let arch = '';

  if (uaData?.getHighEntropyValues) {
    try {
      const high = await uaData.getHighEntropyValues(['architecture', 'platform']);
      if (high.architecture) arch = String(high.architecture).toLowerCase();
      if (high.platform) platform = String(high.platform).toLowerCase();
    } catch {
      // Ignore userAgentData permission/availability failures
    }
  }

  const ua = (navigator.userAgent || '').toLowerCase();
  if (platform.includes('win') || ua.includes('windows')) return 'windows/amd64';
  if (platform.includes('mac') || ua.includes('macintosh') || ua.includes('mac os x')) {
    return 'macos/universal';
  }
  if (platform.includes('linux') || ua.includes('linux')) {
    if (
      arch.includes('arm') ||
      platform.includes('aarch64') ||
      platform.includes('arm') ||
      ua.includes('aarch64') ||
      ua.includes('arm64')
    ) {
      return 'linux/arm64';
    }
    return 'linux/amd64';
  }
  return null;
}

export const PublicDownloadPage: React.FC<Props> = ({ prekeyedToken, backLabel = 'Sign In', onBackToLogin }) => {
  const [meta, setMeta] = useState<DownloadMeta | null>(null);
  const [pin, setPin] = useState('');
  const [busyOs, setBusyOs] = useState<string | null>(null);
  const [detectedKey, setDetectedKey] = useState<TargetKey | null>(null);
  const [downloadedTarget, setDownloadedTarget] = useState<TargetKey | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [turnstileToken, setTurnstileToken] = useState<string>('');
  const [error, setError] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const turnstileRef = useRef<HTMLDivElement | null>(null);
  const turnstileWidgetIdRef = useRef<string | null>(null);

  useEffect(() => {
    apiFetch<DownloadMeta>('/public/download/meta')
      .then(setMeta)
      .catch((e) => setError(e.message));
    detectClientTarget().then(setDetectedKey);
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (prekeyedToken || !meta?.require_turnstile || !meta.turnstile_site_key || !turnstileRef.current) {
      return;
    }
    let cancelled = false;
    const renderWidget = () => {
      const ts = (window as any).turnstile;
      if (cancelled || !ts || !turnstileRef.current) return;
      if (turnstileWidgetIdRef.current !== null) {
        try { ts.remove(turnstileWidgetIdRef.current); } catch { /* noop */ }
        turnstileWidgetIdRef.current = null;
      }
      turnstileWidgetIdRef.current = ts.render(turnstileRef.current, {
        sitekey: meta.turnstile_site_key,
        callback: (tok: string) => setTurnstileToken(tok),
        'expired-callback': () => setTurnstileToken(''),
        'error-callback': () => setTurnstileToken('')
      });
    };
    const existing = document.querySelector('script[data-tb-turnstile="1"]') as HTMLScriptElement | null;
    if ((window as any).turnstile) {
      renderWidget();
    } else if (existing) {
      existing.addEventListener('load', renderWidget, { once: true });
    } else {
      const script = document.createElement('script');
      script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
      script.async = true;
      script.defer = true;
      script.dataset.tbTurnstile = '1';
      script.addEventListener('load', renderWidget, { once: true });
      document.head.appendChild(script);
    }
    return () => {
      cancelled = true;
      const ts = (window as any).turnstile;
      if (ts && turnstileWidgetIdRef.current !== null) {
        try { ts.remove(turnstileWidgetIdRef.current); } catch { /* noop */ }
        turnstileWidgetIdRef.current = null;
      }
    };
  }, [prekeyedToken, meta?.require_turnstile, meta?.turnstile_site_key]);

  const orderedTargets = React.useMemo(() => {
    if (!detectedKey) return TARGETS;
    const primary = TARGETS.find((t) => t.key === detectedKey);
    const rest = TARGETS.filter((t) => t.key !== detectedKey);
    return primary ? [primary, ...rest] : TARGETS;
  }, [detectedKey]);

  async function downloadBlob(url: string, fallbackName: string) {
    const resp = await fetch(url, { credentials: 'include' });
    if (!resp.ok) {
      const txt = await resp.text();
      let msg = txt;
      try {
        const j = JSON.parse(txt);
        msg = j?.message || j?.error || txt;
      } catch {
        // plain text error body
      }
      throw new Error(msg || `Download failed (HTTP ${resp.status})`);
    }
    const cd = resp.headers.get('content-disposition') || '';
    const m = cd.match(/filename="([^"]+)"/i);
    const filename = m?.[1] || fallbackName;
    const blob = await resp.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  }

  async function startDownload(t: DownloadTarget) {
    setError(null);
    setBusyOs(t.key);
    try {
      if (prekeyedToken) {
        await downloadBlob(
          `/api/public/download/prekeyed/${encodeURIComponent(prekeyedToken)}/${t.os}/${t.arch}`,
          `turnbuckle-agent-${t.os}-${t.arch}`
        );
        setDownloadedTarget(t.key);
        return;
      }
      if (meta?.require_access_pin && !pin.trim()) {
        throw new Error('Please enter the required Access PIN.');
      }
      if (meta?.require_turnstile && !turnstileToken) {
        throw new Error('Please complete the human verification check before downloading.');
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
          turnstile_token: meta?.require_turnstile ? turnstileToken : undefined,
          access_pin: meta?.require_access_pin ? pin : undefined
        })
      });
      await downloadBlob(
        `/api/public/download/file/${t.os}/${t.arch}?ticket=${encodeURIComponent(auth.ticket)}`,
        `turnbuckle-agent-${t.os}-${t.arch}`
      );
      if (meta?.require_turnstile && (window as any).turnstile && turnstileWidgetIdRef.current !== null) {
        try { (window as any).turnstile.reset(turnstileWidgetIdRef.current); } catch { /* noop */ }
        setTurnstileToken('');
      }
      setDownloadedTarget(t.key);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusyOs(null);
    }
  }

  const appName = meta?.branding.app_name || 'Turnbuckle';
  const activeGuide = downloadedTarget ? TARGETS.find((t) => t.key === downloadedTarget) : null;
  const linuxInstallCmd = 'chmod +x turnbuckle-agent-* && sudo install -m 0755 turnbuckle-agent-* /usr/local/bin/turnbuckle-agent';

  return (
    <div className="min-h-screen flex items-center justify-center p-6">
      <div className="tb-glass rounded-2xl max-w-3xl w-full p-8 shadow-2xl space-y-6">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <img src={meta?.branding.logo_url || '/branding/logo.png'} alt={appName} className="w-12 h-12 object-contain" />
            <div>
              <h1 className="text-2xl font-bold">Download {appName}</h1>
              <p className="text-xs opacity-75">
                {prekeyedToken
                  ? 'Pre-configured organization installer — sign in after installation to connect.'
                  : 'Install the VPN client on your device, then sign in with your account to connect.'}
              </p>
            </div>
          </div>
          {onBackToLogin && (
            <button type="button" onClick={onBackToLogin} className="text-xs flex items-center gap-1 opacity-75 hover:opacity-100 whitespace-nowrap">
              <ArrowLeft className="w-4 h-4" /> {backLabel}
            </button>
          )}
        </div>

        {error && <div className="p-3 rounded-lg bg-red-500/15 border border-red-500/40 text-red-400 text-sm">{error}</div>}

        {meta && !meta.enabled && !prekeyedToken ? (
          <div className="p-6 rounded-xl border border-amber-500/40 bg-amber-500/10 text-sm">
            Public downloads are disabled by your administrator. Request an enrollment link from your IT team.
          </div>
        ) : (
          <div className="space-y-6">
            {!prekeyedToken && meta?.require_access_pin && (
              <div>
                <label className="block text-xs font-medium mb-1">Organization Access PIN</label>
                <input
                  className="tb-input max-w-xs"
                  type="password"
                  value={pin}
                  onChange={(e) => setPin(e.target.value)}
                  placeholder="Enter access PIN"
                />
              </div>
            )}

            {!prekeyedToken && meta?.require_turnstile && meta.turnstile_site_key && (
              <div ref={turnstileRef} className="min-h-[65px]" />
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              {orderedTargets.map((t) => {
                const slot = meta?.available_slots.find((s) => s.os === t.os && s.arch === t.arch);
                const isDetected = detectedKey === t.key;
                return (
                  <div
                    key={t.key}
                    className={`p-5 rounded-xl border flex flex-col justify-between gap-4 transition ${
                      isDetected
                        ? 'border-sky-500/70 bg-sky-500/5 ring-2 ring-sky-500/25 shadow-lg'
                        : 'border-slate-500/20'
                    }`}
                  >
                    <div>
                      <div className="flex items-start justify-between gap-2">
                        <div className="space-y-1">
                          <div className="font-semibold flex items-center gap-2">
                            <Cpu className="w-4 h-4 text-sky-400 shrink-0" />
                            <span>{t.label}</span>
                          </div>
                          <div className="text-xs opacity-70">{t.subtitle}</div>
                        </div>
                        <span className="text-[11px] px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-400 shrink-0">
                          {slot ? `v${slot.version}` : 'Installer'}
                        </span>
                      </div>

                      {isDetected && (
                        <div className="inline-flex items-center gap-1 mt-2.5 text-[11px] font-medium px-2.5 py-0.5 rounded-full bg-sky-500/15 text-sky-500 dark:text-sky-300">
                          <Sparkles className="w-3 h-3" /> Recommended for your device
                        </div>
                      )}

                      {slot?.signed_pe && (
                        <div className="text-xs text-emerald-500 dark:text-emerald-400 flex items-center gap-1 mt-2">
                          <ShieldCheck className="w-3.5 h-3.5" /> Verified Signature
                        </div>
                      )}

                      {slot?.sha256 && (
                        <details className="mt-2.5 text-[11px] opacity-70">
                          <summary className="cursor-pointer hover:opacity-100 select-none">Verify SHA-256 checksum</summary>
                          <div className="mt-1 font-mono text-[10px] break-all select-all p-2 rounded bg-slate-500/10">
                            {slot.sha256}
                          </div>
                        </details>
                      )}
                    </div>

                    <button
                      onClick={() => startDownload(t)}
                      disabled={busyOs !== null}
                      className="w-full py-2.5 px-3 rounded-lg tb-btn-primary text-sm font-medium flex items-center justify-center gap-2 disabled:opacity-60"
                    >
                      <Download className="w-4 h-4" />
                      {busyOs === t.key ? 'Preparing download...' : isDetected ? t.ctaLabel : `Download ${t.label}`}
                    </button>
                  </div>
                );
              })}
            </div>

            {activeGuide && (
              <div className="p-5 rounded-xl border border-emerald-500/35 bg-emerald-500/5 space-y-3" data-testid="post-download-guide">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-sm flex items-center gap-2 text-emerald-600 dark:text-emerald-400">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    Next Steps to Connect on {activeGuide.label}
                  </div>
                  <div className="flex flex-wrap gap-1.5 text-[11px]">
                    {TARGETS.map((opt) => (
                      <button
                        key={opt.key}
                        type="button"
                        onClick={() => setDownloadedTarget(opt.key)}
                        className={`px-2 py-0.5 rounded border ${
                          activeGuide.key === opt.key
                            ? 'border-emerald-500/60 bg-emerald-500/15 font-medium'
                            : 'border-slate-500/25 opacity-70 hover:opacity-100'
                        }`}
                      >
                        {opt.os === 'windows' ? 'Windows' : opt.os === 'macos' ? 'macOS' : opt.arch === 'arm64' ? 'Linux ARM64' : 'Linux'}
                      </button>
                    ))}
                  </div>
                </div>

                {activeGuide.os === 'windows' && (
                  <ol className="list-decimal list-inside space-y-1.5 text-xs opacity-90">
                    <li>Open the downloaded <strong>{appName}</strong> installer from your Downloads folder and approve any security prompt if shown.</li>
                    <li>Look for the <strong>{appName}</strong> icon in the Windows system tray (near the clock in the bottom-right corner).</li>
                    <li>Right-click the tray icon, choose <strong>Sign In / Re-Authenticate</strong>, and complete login in your browser to connect.</li>
                  </ol>
                )}

                {activeGuide.os === 'macos' && (
                  <ol className="list-decimal list-inside space-y-1.5 text-xs opacity-90">
                    <li>Open the downloaded installer package or launcher and follow the macOS prompts to complete installation.</li>
                    <li>Open <strong>{appName}</strong> from Applications or look for the ribbon icon in your top macOS menu bar.</li>
                    <li>Click <strong>Sign In / Re-Authenticate</strong> in the menu bar item to activate your VPN session.</li>
                  </ol>
                )}

                {activeGuide.os === 'linux' && (
                  <div className="space-y-2 text-xs opacity-90">
                    <ol className="list-decimal list-inside space-y-1.5">
                      <li>Make the downloaded binary executable and install it to your system path:</li>
                    </ol>
                    <div className="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-slate-900 text-slate-100 font-mono text-[11px]">
                      <code className="overflow-x-auto whitespace-nowrap">{linuxInstallCmd}</code>
                      <button
                        type="button"
                        onClick={() => {
                          navigator.clipboard?.writeText(linuxInstallCmd);
                          setCopiedCmd(true);
                          if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
                          copyTimerRef.current = window.setTimeout(() => setCopiedCmd(false), 2000);
                        }}
                        className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 flex items-center gap-1 shrink-0"
                      >
                        {copiedCmd ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                        {copiedCmd ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                    <ol className="list-decimal list-inside space-y-1.5" start={2}>
                      <li>
                        {prekeyedToken
                          ? <>Run <code>sudo turnbuckle-agent login</code> (your pre-configured server URL is already embedded).</>
                          : <>Enroll and sign in with <code>sudo turnbuckle-agent enroll --server {window.location.origin}</code> followed by <code>sudo turnbuckle-agent login</code>.</>}
                      </li>
                      <li>Start the background service with <code>sudo turnbuckle-agent service</code> and optionally launch <code>turnbuckle-tray</code> on desktop environments.</li>
                    </ol>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
