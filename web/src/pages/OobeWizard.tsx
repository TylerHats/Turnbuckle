import React, { useEffect, useState } from 'react';
import { CheckCircle2, XCircle, ShieldCheck, Server, Network, Mail, ArrowRight } from 'lucide-react';
import { apiFetch } from '../api';
import type { BrandingConfig, RelayNetworkConfig } from '../types';

interface Props {
  branding: BrandingConfig;
  onComplete: () => void;
}

export const OobeWizard: React.FC<Props> = ({ branding, onComplete }) => {
  const [step, setStep] = useState(1);
  const [appName, setAppName] = useState(branding.app_name || 'Turnbuckle');
  const [primaryColor, setPrimaryColor] = useState(branding.primary_color || '#2563EB');
  const [accentColor, setAccentColor] = useState(branding.accent_color || '#0EA5E9');
  const [secondaryColor, setSecondaryColor] = useState(branding.secondary_color || '#2DD4BF');

  const [publicUrl, setPublicUrl] = useState(window.location.origin);
  const [behindProxy, setBehindProxy] = useState(false);
  const [trustedProxies, setTrustedProxies] = useState('127.0.0.1/32, ::1/128');
  const [proxyTest, setProxyTest] = useState<{ all_ok: boolean; checks: { name: string; ok: boolean; detail: string }[] } | null>(null);

  const [relay, setRelay] = useState<RelayNetworkConfig>({
    builtin_relay_enabled: true,
    public_host: window.location.hostname || 'localhost',
    stun_port: 3478,
    stuns_port: 5349,
    turn_port: 3478,
    turns_port: 5349,
    wss_relay_enabled: true,
    wss_relay_path: '/ws/relay',
    external_stun_urls: [],
    external_turn_urls: [],
    external_turn_shared_secret_configured: false,
    revision: 1
  });
  const [extStun, setExtStun] = useState('');
  const [extTurn, setExtTurn] = useState('');
  const [relayTest, setRelayTest] = useState<{ all_ok: boolean; checks: { name: string; ok: boolean; latency_ms: number; detail: string }[] } | null>(null);

  const [adminEmail, setAdminEmail] = useState('');
  const [adminName, setAdminName] = useState('System Administrator');
  const [adminPassword, setAdminPassword] = useState('');
  const [tenantName, setTenantName] = useState('');
  const [tenantSlug, setTenantSlug] = useState('');

  const [smtpEnabled, setSmtpEnabled] = useState(false);
  const [smtpHost, setSmtpHost] = useState('');
  const [smtpPort, setSmtpPort] = useState(587);
  const [smtpUser, setSmtpUser] = useState('');
  const [smtpPass, setSmtpPass] = useState('');
  const [smtpFrom, setSmtpFrom] = useState('');
  const [smtpTestRecipient, setSmtpTestRecipient] = useState('');
  const [smtpStatus, setSmtpStatus] = useState<string | null>(null);

  const [bootstrapTokenRequired, setBootstrapTokenRequired] = useState(false);
  const [bootstrapToken, setBootstrapToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<{ bootstrap_token_required?: boolean; via_trusted_proxy: boolean; relay: RelayNetworkConfig }>('/oobe/status')
      .then((res) => {
        setBootstrapTokenRequired(!!res.bootstrap_token_required);
        if (res.via_trusted_proxy) setBehindProxy(true);
        if (res.relay) setRelay(res.relay);
      })
      .catch(() => {});
  }, []);

  const oobeHeaders = (): Record<string, string> =>
    bootstrapToken.trim() ? { 'X-Oobe-Token': bootstrapToken.trim() } : {};

  async function runProxySelfTest() {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<typeof proxyTest>('/oobe/test-proxy', {
        method: 'POST',
        headers: oobeHeaders(),
        body: JSON.stringify({
          public_url: publicUrl,
          behind_reverse_proxy: behindProxy,
          trusted_proxies: trustedProxies.split(',').map((s) => s.trim()).filter(Boolean),
          bootstrap_token: bootstrapToken.trim() || undefined
        })
      });
      setProxyTest(res);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  async function runRelaySelfTest() {
    setBusy(true);
    setError(null);
    try {
      const payload: RelayNetworkConfig = {
        ...relay,
        external_stun_urls: extStun.split(',').map((s) => s.trim()).filter(Boolean),
        external_turn_urls: extTurn.split(',').map((s) => s.trim()).filter(Boolean)
      };
      const res = await apiFetch<typeof relayTest>('/oobe/test-relay', {
        method: 'POST',
        headers: oobeHeaders(),
        body: JSON.stringify({ ...payload, bootstrap_token: bootstrapToken.trim() || undefined })
      });
      setRelayTest(res);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  async function runSmtpTest() {
    setBusy(true);
    setSmtpStatus(null);
    try {
      await apiFetch('/oobe/test-smtp', {
        method: 'POST',
        headers: oobeHeaders(),
        body: JSON.stringify({
          smtp: {
            enabled: smtpEnabled,
            host: smtpHost,
            port: smtpPort,
            username: smtpUser,
            password: smtpPass,
            from_email: smtpFrom,
            from_name: appName,
            tls_mode: 'starttls'
          },
          test_recipient: smtpTestRecipient,
          bootstrap_token: bootstrapToken.trim() || undefined
        })
      });
      setSmtpStatus('Test email delivered successfully!');
    } catch (e: any) {
      setSmtpStatus(`Failed: ${e.message}`);
    } finally {
      setBusy(false);
    }
  }

  async function finishSetup() {
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/oobe/complete', {
        method: 'POST',
        headers: oobeHeaders(),
        body: JSON.stringify({
          bootstrap_token: bootstrapToken.trim() || undefined,
          app_name: appName,
          primary_color: primaryColor,
          accent_color: accentColor,
          secondary_color: secondaryColor,
          proxy: {
            public_url: publicUrl,
            behind_reverse_proxy: behindProxy,
            trusted_proxies: trustedProxies.split(',').map((s) => s.trim()).filter(Boolean)
          },
          relay: {
            ...relay,
            external_stun_urls: extStun.split(',').map((s) => s.trim()).filter(Boolean),
            external_turn_urls: extTurn.split(',').map((s) => s.trim()).filter(Boolean)
          },
          smtp: smtpEnabled
            ? {
                enabled: true,
                host: smtpHost,
                port: smtpPort,
                username: smtpUser,
                password: smtpPass,
                from_email: smtpFrom,
                from_name: appName,
                tls_mode: 'starttls'
              }
            : null,
          admin_email: adminEmail,
          admin_display_name: adminName,
          admin_password: adminPassword,
          initial_tenant_name: tenantName,
          initial_tenant_slug: tenantSlug
        })
      });
      onComplete();
    } catch (e: any) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center p-6">
      <div className="tb-glass rounded-2xl max-w-3xl w-full p-8 shadow-2xl">
        <div className="flex items-center gap-4 mb-6">
          <img src="/branding/logo.png" alt="Logo" className="w-12 h-12 object-contain" />
          <div>
            <h1 className="text-2xl font-bold tracking-tight">Welcome to {appName} Setup</h1>
            <p className="text-sm opacity-75">Step {step} of 5 · Guided initial configuration & connectivity checks</p>
          </div>
        </div>

        <div className="grid grid-cols-5 gap-2 mb-8">
          {['Brand', 'Reverse Proxy', 'STUN/TURN/Relay', 'Admin & Tenant', 'SMTP & Finish'].map((label, idx) => (
            <button
              key={label}
              onClick={() => setStep(idx + 1)}
              className={`py-2 px-2 rounded-lg text-xs font-medium transition ${
                step === idx + 1 ? 'tb-btn-primary shadow' : 'opacity-65 hover:opacity-100 border border-slate-500/25'
              }`}
            >
              {idx + 1}. {label}
            </button>
          ))}
        </div>

        {error && (
          <div className="mb-4 p-3 rounded-lg bg-red-500/15 border border-red-500/40 text-red-400 text-sm">
            {error}
          </div>
        )}

        {bootstrapTokenRequired && (
          <div className="mb-5 p-3.5 rounded-xl border border-amber-500/40 bg-amber-500/10 space-y-2">
            <label className="block text-xs font-semibold text-amber-300">
              First-Boot Setup Token Required (from server startup log or <code className="font-mono">data/.oobe-bootstrap-token</code>)
            </label>
            <input
              type="password"
              className="tb-input font-mono text-xs"
              placeholder="Paste setup token (X-Oobe-Token)"
              value={bootstrapToken}
              onChange={(e) => setBootstrapToken(e.target.value)}
            />
          </div>
        )}

        {step === 1 && (
          <div className="space-y-4">
            <h2 className="text-lg font-semibold flex items-center gap-2"><ShieldCheck className="w-5 h-5 text-sky-400" /> White-Label Branding Defaults</h2>
            <div>
              <label className="block text-sm font-medium mb-1">Platform Name</label>
              <input className="tb-input" value={appName} onChange={(e) => setAppName(e.target.value)} />
            </div>
            <div className="grid grid-cols-3 gap-4">
              <div>
                <label className="block text-xs mb-1">Primary Color</label>
                <input type="color" className="w-full h-10 rounded cursor-pointer" value={primaryColor} onChange={(e) => setPrimaryColor(e.target.value)} />
              </div>
              <div>
                <label className="block text-xs mb-1">Accent Color</label>
                <input type="color" className="w-full h-10 rounded cursor-pointer" value={accentColor} onChange={(e) => setAccentColor(e.target.value)} />
              </div>
              <div>
                <label className="block text-xs mb-1">Secondary Highlight</label>
                <input type="color" className="w-full h-10 rounded cursor-pointer" value={secondaryColor} onChange={(e) => setSecondaryColor(e.target.value)} />
              </div>
            </div>
          </div>
        )}

        {step === 2 && (
          <div className="space-y-4">
            <h2 className="text-lg font-semibold flex items-center gap-2"><Server className="w-5 h-5 text-sky-400" /> Reverse Proxy & Public Origin Self-Test</h2>
            <div>
              <label className="block text-sm font-medium mb-1">Public Site URL (used for Passkeys, OIDC SSO & Installers)</label>
              <input className="tb-input" value={publicUrl} onChange={(e) => setPublicUrl(e.target.value)} placeholder="https://vpn.yourdomain.com" />
            </div>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={behindProxy} onChange={(e) => setBehindProxy(e.target.checked)} />
              Running behind a reverse proxy (Nginx, Caddy, Traefik)
            </label>
            {behindProxy && (
              <div>
                <label className="block text-sm font-medium mb-1">Trusted Proxy CIDRs (comma-separated)</label>
                <input className="tb-input" value={trustedProxies} onChange={(e) => setTrustedProxies(e.target.value)} />
                <p className="text-xs opacity-70 mt-1">
                  Add only your reverse proxy source address. The self-test prints the socket peer address (in Docker bridge mode this is the bridge gateway, not 127.0.0.1).
                </p>
              </div>
            )}
            <button onClick={runProxySelfTest} disabled={busy} className="px-4 py-2 rounded-lg tb-btn-primary text-sm font-medium">
              {busy ? 'Testing...' : 'Run Reverse Proxy Self-Test'}
            </button>
            {proxyTest && (
              <div className="space-y-2 mt-3">
                {proxyTest.checks.map((c) => (
                  <div key={c.name} className="flex items-start gap-2 text-sm p-2.5 rounded-lg border border-slate-500/20">
                    {c.ok ? <CheckCircle2 className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" /> : <XCircle className="w-4 h-4 text-amber-400 mt-0.5 shrink-0" />}
                    <div>
                      <div className="font-medium">{c.name}</div>
                      <div className="text-xs opacity-75">{c.detail}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {step === 3 && (
          <div className="space-y-4">
            <h2 className="text-lg font-semibold flex items-center gap-2"><Network className="w-5 h-5 text-sky-400" /> Built-In STUN / STUNS / TURN / TURNS & WSS Relay</h2>
            <label className="flex items-center gap-2 text-sm font-medium">
              <input
                type="checkbox"
                checked={relay.builtin_relay_enabled}
                onChange={(e) => setRelay({ ...relay, builtin_relay_enabled: e.target.checked })}
              />
              Enable Built-in STUN/STUNS/TURN/TURNS Server (agents sync custom ports automatically over HTTPS)
            </label>
            <div>
              <label className="block text-sm font-medium mb-1">Public Relay Host / Domain</label>
              <input className="tb-input" value={relay.public_host} onChange={(e) => setRelay({ ...relay, public_host: e.target.value })} />
            </div>
            {relay.builtin_relay_enabled ? (
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div>
                  <label className="block text-xs mb-1">STUN Port (UDP/TCP)</label>
                  <input type="number" className="tb-input" value={relay.stun_port} onChange={(e) => setRelay({ ...relay, stun_port: Number(e.target.value) })} />
                </div>
                <div>
                  <label className="block text-xs mb-1">STUNS TLS Port</label>
                  <input type="number" className="tb-input" value={relay.stuns_port} onChange={(e) => setRelay({ ...relay, stuns_port: Number(e.target.value) })} />
                </div>
                <div>
                  <label className="block text-xs mb-1">TURN Port (UDP)</label>
                  <input type="number" className="tb-input" value={relay.turn_port} onChange={(e) => setRelay({ ...relay, turn_port: Number(e.target.value) })} />
                </div>
                <div>
                  <label className="block text-xs mb-1">TURNS TLS Port</label>
                  <input type="number" className="tb-input" value={relay.turns_port} onChange={(e) => setRelay({ ...relay, turns_port: Number(e.target.value) })} />
                </div>
              </div>
            ) : (
              <div className="space-y-3">
                <div>
                  <label className="block text-xs mb-1">External Coturn STUN URLs (comma-separated)</label>
                  <input className="tb-input" value={extStun} onChange={(e) => setExtStun(e.target.value)} placeholder="stun:turn.yourdomain.com:3478" />
                </div>
                <div>
                  <label className="block text-xs mb-1">External Coturn TURN URLs (comma-separated)</label>
                  <input className="tb-input" value={extTurn} onChange={(e) => setExtTurn(e.target.value)} placeholder="turn:turn.yourdomain.com:3478, turns:turn.yourdomain.com:5349" />
                </div>
              </div>
            )}
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={relay.wss_relay_enabled}
                onChange={(e) => setRelay({ ...relay, wss_relay_enabled: e.target.checked })}
              />
              Enable HTTPS WebSocket fallback relay (port 443)
            </label>
            <button onClick={runRelaySelfTest} disabled={busy} className="px-4 py-2 rounded-lg tb-btn-primary text-sm font-medium">
              {busy ? 'Testing...' : 'Test Relay Connectivity'}
            </button>
            {relayTest && (
              <div className="space-y-2 mt-2">
                {relayTest.checks.map((c) => (
                  <div key={c.name} className="flex items-start gap-2 text-sm p-2.5 rounded-lg border border-slate-500/20">
                    {c.ok ? <CheckCircle2 className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" /> : <XCircle className="w-4 h-4 text-red-400 mt-0.5 shrink-0" />}
                    <div>
                      <div className="font-medium">{c.name} <span className="text-xs opacity-60">({c.latency_ms} ms)</span></div>
                      <div className="text-xs opacity-75">{c.detail}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {step === 4 && (
          <div className="space-y-4">
            <h2 className="text-lg font-semibold">Global Administrator & Initial Tenant</h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs mb-1">Admin Email</label>
                <input type="email" className="tb-input" value={adminEmail} onChange={(e) => setAdminEmail(e.target.value)} placeholder="admin@yourdomain.com" />
              </div>
              <div>
                <label className="block text-xs mb-1">Display Name</label>
                <input className="tb-input" value={adminName} onChange={(e) => setAdminName(e.target.value)} />
              </div>
            </div>
            <div>
              <label className="block text-xs mb-1">Password (min 8 chars)</label>
              <input type="password" className="tb-input" value={adminPassword} onChange={(e) => setAdminPassword(e.target.value)} />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-slate-500/20">
              <div>
                <label className="block text-xs mb-1">Initial Tenant Name</label>
                <input className="tb-input" value={tenantName} onChange={(e) => setTenantName(e.target.value)} placeholder="Organization Name" />
              </div>
              <div>
                <label className="block text-xs mb-1">Tenant Slug (Mesh DNS suffix)</label>
                <input className="tb-input" value={tenantSlug} onChange={(e) => setTenantSlug(e.target.value)} placeholder="organization-slug" />
              </div>
            </div>
          </div>
        )}

        {step === 5 && (
          <div className="space-y-4">
            <h2 className="text-lg font-semibold flex items-center gap-2"><Mail className="w-5 h-5 text-sky-400" /> Optional SMTP Configuration & Complete</h2>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={smtpEnabled} onChange={(e) => setSmtpEnabled(e.target.checked)} />
              Configure SMTP now (for self-service password resets & email alerts)
            </label>
            {smtpEnabled && (
              <div className="space-y-3 p-4 rounded-xl border border-slate-500/20">
                <div className="grid grid-cols-3 gap-3">
                  <div className="col-span-2">
                    <label className="block text-xs mb-1">SMTP Host</label>
                    <input className="tb-input" value={smtpHost} onChange={(e) => setSmtpHost(e.target.value)} />
                  </div>
                  <div>
                    <label className="block text-xs mb-1">Port</label>
                    <input type="number" className="tb-input" value={smtpPort} onChange={(e) => setSmtpPort(Number(e.target.value))} />
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs mb-1">Username</label>
                    <input className="tb-input" value={smtpUser} onChange={(e) => setSmtpUser(e.target.value)} />
                  </div>
                  <div>
                    <label className="block text-xs mb-1">Password</label>
                    <input type="password" className="tb-input" value={smtpPass} onChange={(e) => setSmtpPass(e.target.value)} />
                  </div>
                </div>
                <div>
                  <label className="block text-xs mb-1">From Email</label>
                  <input type="email" className="tb-input" value={smtpFrom} onChange={(e) => setSmtpFrom(e.target.value)} placeholder="noreply@yourdomain.com" />
                </div>
                <div className="flex gap-2 items-end">
                  <div className="flex-1">
                    <label className="block text-xs mb-1">Test Recipient</label>
                    <input type="email" className="tb-input" value={smtpTestRecipient} onChange={(e) => setSmtpTestRecipient(e.target.value)} placeholder="admin@yourdomain.com" />
                  </div>
                  <button onClick={runSmtpTest} disabled={busy} className="px-3 py-2 rounded-lg border border-sky-500/40 text-sm">
                    Send Test
                  </button>
                </div>
                {smtpStatus && <div className="text-xs opacity-80">{smtpStatus}</div>}
              </div>
            )}
          </div>
        )}

        <div className="flex justify-between mt-8 pt-4 border-t border-slate-500/20">
          <button
            disabled={step === 1}
            onClick={() => setStep((s) => Math.max(1, s - 1))}
            className="px-4 py-2 rounded-lg border border-slate-500/30 text-sm disabled:opacity-40"
          >
            Back
          </button>
          {step < 5 ? (
            <button
              onClick={() => setStep((s) => Math.min(5, s + 1))}
              className="px-5 py-2 rounded-lg tb-btn-primary text-sm font-medium flex items-center gap-2"
            >
              Next <ArrowRight className="w-4 h-4" />
            </button>
          ) : (
            <button
              onClick={finishSetup}
              disabled={busy || !adminEmail.trim() || !tenantName.trim() || !tenantSlug.trim() || adminPassword.length < 8}
              className="px-6 py-2 rounded-lg tb-btn-primary text-sm font-semibold disabled:opacity-40"
            >
              {busy ? 'Finalizing...' : `Finish ${appName} Setup`}
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
