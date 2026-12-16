import React, { useEffect, useState } from 'react';
import {
  Building2, GitMerge, Radio, ShieldCheck, Palette, Mail, FileSignature, HardDrive, RefreshCw, KeyRound, Activity
} from 'lucide-react';
import { apiFetch } from '../api';
import type { BrandingConfig, RelayNetworkConfig, TenantRecord } from '../types';

interface Props {
  onBrandingChanged: (b: BrandingConfig) => void;
  onTenantsChanged: () => void;
}

export const SystemAdmin: React.FC<Props> = ({ onBrandingChanged, onTenantsChanged }) => {
  const [tab, setTab] = useState<'tenants' | 'bridges' | 'relay' | 'safety' | 'branding' | 'smtp' | 'signing' | 'backups' | 'updates' | 'oidc' | 'audit'>('tenants');
  const [overview, setOverview] = useState<any>(null);
  const [tenants, setTenants] = useState<TenantRecord[]>([]);
  const [bridges, setBridges] = useState<any[]>([]);
  const [backups, setBackups] = useState<any[]>([]);
  const [slots, setSlots] = useState<any[]>([]);
  const [oidcs, setOidcs] = useState<any[]>([]);
  const [auditResp, setAuditResp] = useState<{ chain_valid: boolean; verified_count: number; logs: any[] } | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  // Forms
  const [newTenantName, setNewTenantName] = useState('');
  const [newTenantSlug, setNewTenantSlug] = useState('');
  const [bridgeName, setBridgeName] = useState('');
  const [bridgeSrc, setBridgeSrc] = useState('');
  const [bridgeDst, setBridgeDst] = useState('');
  const [bridgeMins, setBridgeMins] = useState<number>(60);
  const [bridgeBi, setBridgeBi] = useState(true);

  const [relayTest, setRelayTest] = useState<any>(null);
  const [smtpTestRcpt, setSmtpTestRcpt] = useState('');
  const [signTestRes, setSignTestRes] = useState<any>(null);
  const [updateCheckRes, setUpdateCheckRes] = useState<any>(null);
  const [syncResults, setSyncResults] = useState<any[]>([]);
  const [scimTokens, setScimTokens] = useState<any[]>([]);
  const [scimTokName, setScimTokName] = useState('');
  const [newScimToken, setNewScimToken] = useState<string | null>(null);

  const [oidcName, setOidcName] = useState('');
  const [oidcIssuer, setOidcIssuer] = useState('');
  const [oidcClientId, setOidcClientId] = useState('');
  const [oidcSecret, setOidcSecret] = useState('');
  const [oidcScopes, setOidcScopes] = useState('openid profile email');
  const [oidcGroupClaim, setOidcGroupClaim] = useState('groups');
  const [oidcAdminGroup, setOidcAdminGroup] = useState('');
  const [oidcTenantMapJson, setOidcTenantMapJson] = useState('{}');
  const [oidcRequireVerifiedEmail, setOidcRequireVerifiedEmail] = useState(true);

  async function loadAll() {
    const [ov, tn, br, bk, sl, oi, sc, au] = await Promise.all([
      apiFetch<any>('/admin/overview'),
      apiFetch<TenantRecord[]>('/tenants'),
      apiFetch<any[]>('/admin/bridges'),
      apiFetch<any[]>('/admin/backups'),
      apiFetch<any[]>('/admin/agent-slots'),
      apiFetch<any[]>('/admin/oidc'),
      apiFetch<any[]>('/admin/scim/tokens').catch(() => []),
      apiFetch<any>('/admin/audit')
    ]);
    setOverview(ov);
    setTenants(tn);
    setBridges(br);
    setBackups(bk);
    setSlots(sl);
    setOidcs(oi);
    setScimTokens(sc);
    setAuditResp(au);
    if (tn.length >= 2 && !bridgeSrc) {
      setBridgeSrc(tn[0].id);
      setBridgeDst(tn[1].id);
    }
  }

  useEffect(() => {
    loadAll().catch((e) => setErr(e.message));
  }, []);

  if (!overview) return <div className="p-8 text-sm opacity-75">Loading System Administration...</div>;

  const relay: RelayNetworkConfig = overview.relay;
  const branding: BrandingConfig = overview.branding;
  const safety = overview.download_safety;
  const smtp = overview.smtp;
  const signing = overview.signing;
  const updater = overview.updater;

  const nav = [
    { id: 'tenants', label: 'Tenants', icon: Building2 },
    { id: 'bridges', label: 'Cross-Tenant Bridges', icon: GitMerge },
    { id: 'relay', label: 'STUN/TURN/Relay', icon: Radio },
    { id: 'safety', label: 'Download Protection', icon: ShieldCheck },
    { id: 'branding', label: 'Branding & Appearance', icon: Palette },
    { id: 'smtp', label: 'SMTP Mailer', icon: Mail },
    { id: 'signing', label: 'Windows Signing API', icon: FileSignature },
    { id: 'backups', label: 'Encrypted Backups', icon: HardDrive },
    { id: 'updates', label: 'Updates & Client Packages', icon: RefreshCw },
    { id: 'oidc', label: 'Single Sign-On (OIDC)', icon: KeyRound },
    { id: 'audit', label: 'Audit Chain & SIEM', icon: Activity }
  ] as const;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap gap-1.5">
        {nav.map((n) => {
          const Icon = n.icon;
          return (
            <button
              key={n.id}
              onClick={() => setTab(n.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 ${
                tab === n.id ? 'tb-btn-primary shadow' : 'tb-glass opacity-80 hover:opacity-100'
              }`}
            >
              <Icon className="w-3.5 h-3.5" /> {n.label}
            </button>
          );
        })}
      </div>

      {msg && <div className="p-3 rounded-xl bg-emerald-500/15 border border-emerald-500/35 text-emerald-400 text-xs">{msg}</div>}
      {err && <div className="p-3 rounded-xl bg-red-500/15 border border-red-500/35 text-red-400 text-xs">{err}</div>}

      {tab === 'tenants' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <div className="flex justify-between items-center">
            <h3 className="font-semibold">Managed Tenants ({tenants.length}) · Online Agents: {overview.online_agents}</h3>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <input className="tb-input" placeholder="Tenant Name" value={newTenantName} onChange={(e) => setNewTenantName(e.target.value)} />
            <input className="tb-input" placeholder="slug" value={newTenantSlug} onChange={(e) => setNewTenantSlug(e.target.value)} />
            <button
              onClick={async () => {
                await apiFetch('/tenants', { method: 'POST', body: JSON.stringify({ name: newTenantName, slug: newTenantSlug }) });
                setNewTenantName('');
                setNewTenantSlug('');
                onTenantsChanged();
                loadAll();
              }}
              className="px-4 py-2 rounded-lg tb-btn-primary text-sm font-medium"
            >
              Create Isolated Tenant
            </button>
          </div>
          <div className="space-y-2">
            {tenants.map((t) => (
              <div key={t.id} className="p-3 rounded-xl border border-slate-500/20 flex items-center justify-between text-sm">
                <div><strong>{t.name}</strong> ({t.slug}) · <code className="font-mono text-xs">{t.overlay_cidr}</code></div>
                <button onClick={() => apiFetch(`/tenants/${t.id}`, { method: 'DELETE' }).then(() => { onTenantsChanged(); loadAll(); })} className="text-xs text-red-400 hover:underline">Delete</button>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'bridges' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h3 className="font-semibold">Cross-Tenant Bridges (Temporary or Permanent)</h3>
          <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
            <input className="tb-input" placeholder="Bridge Name" value={bridgeName} onChange={(e) => setBridgeName(e.target.value)} />
            <select className="tb-input" value={bridgeSrc} onChange={(e) => setBridgeSrc(e.target.value)}>
              {tenants.map((t) => <option key={t.id} value={t.id}>From: {t.name}</option>)}
            </select>
            <select className="tb-input" value={bridgeDst} onChange={(e) => setBridgeDst(e.target.value)}>
              {tenants.map((t) => <option key={t.id} value={t.id}>To: {t.name}</option>)}
            </select>
            <input type="number" className="tb-input" placeholder="Minutes (0=perm)" value={bridgeMins} onChange={(e) => setBridgeMins(Number(e.target.value))} />
            <button
              onClick={async () => {
                await apiFetch('/admin/bridges', {
                  method: 'POST',
                  body: JSON.stringify({
                    name: bridgeName || 'Cross-Tenant Bridge',
                    scope: 'tenant',
                    src_tenant_id: bridgeSrc,
                    dst_tenant_id: bridgeDst,
                    bidirectional: bridgeBi,
                    duration_minutes: bridgeMins > 0 ? bridgeMins : null
                  })
                });
                loadAll();
              }}
              className="px-3 py-2 rounded-lg tb-btn-primary text-xs font-medium"
            >
              Create Bridge
            </button>
          </div>
          <label className="flex items-center gap-2 text-xs">
            <input type="checkbox" checked={bridgeBi} onChange={(e) => setBridgeBi(e.target.checked)} /> Bidirectional traffic
          </label>
          {bridges.map((b) => (
            <div key={b.id} className="p-3 rounded-xl border border-slate-500/20 flex items-center justify-between text-xs">
              <span><strong>{b.name}</strong> · {b.scope} · {b.expires_at ? `Expires: ${b.expires_at}` : 'Permanent'}</span>
              <button onClick={() => apiFetch(`/admin/bridges/${b.id}`, { method: 'DELETE' }).then(loadAll)} className="text-red-400">Delete</button>
            </div>
          ))}
        </div>
      )}

      {tab === 'relay' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h3 className="font-semibold">Built-in STUN/STUNS/TURN/TURNS & HTTPS/WSS Relay Module</h3>
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={relay.builtin_relay_enabled}
              onChange={(e) => setOverview({ ...overview, relay: { ...relay, builtin_relay_enabled: e.target.checked } })}
            />
            Enable Built-in STUN/STUNS/TURN/TURNS (disable server-wide to point agents at External Coturn)
          </label>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <input className="tb-input" value={relay.public_host} onChange={(e) => setOverview({ ...overview, relay: { ...relay, public_host: e.target.value } })} placeholder="Public Host" />
            <input type="number" className="tb-input" value={relay.stun_port} onChange={(e) => setOverview({ ...overview, relay: { ...relay, stun_port: Number(e.target.value) } })} />
            <input type="number" className="tb-input" value={relay.stuns_port} onChange={(e) => setOverview({ ...overview, relay: { ...relay, stuns_port: Number(e.target.value) } })} />
            <input type="number" className="tb-input" value={relay.turn_port} onChange={(e) => setOverview({ ...overview, relay: { ...relay, turn_port: Number(e.target.value) } })} />
            <input type="number" className="tb-input" value={relay.turns_port} onChange={(e) => setOverview({ ...overview, relay: { ...relay, turns_port: Number(e.target.value) } })} />
          </div>
          <div className="flex gap-3">
            <button onClick={async () => { await apiFetch('/admin/relay', { method: 'PUT', body: JSON.stringify(overview.relay) }); setMsg('Relay settings saved & synced to agents.'); }} className="px-4 py-2 rounded-lg tb-btn-primary text-sm">Save & Sync Agents</button>
            <button onClick={async () => { setRelayTest(await apiFetch('/admin/relay/self-test', { method: 'POST' })); }} className="px-4 py-2 rounded-lg border border-sky-500/40 text-sm">Run Live Self-Tests</button>
          </div>
          {relayTest && <pre className="text-xs p-3 rounded-lg bg-slate-900/70 text-slate-100 overflow-x-auto">{JSON.stringify(relayTest, null, 2)}</pre>}
        </div>
      )}

      {tab === 'safety' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h3 className="font-semibold">Public Download Protection</h3>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-sm">
            <label className="flex items-center gap-2"><input type="checkbox" checked={safety.public_downloads_enabled} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, public_downloads_enabled: e.target.checked } })} /> Public Downloads Enabled</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={safety.require_altcha_pow} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, require_altcha_pow: e.target.checked } })} /> Enable Automated Bot Protection</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={safety.require_access_pin} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, require_access_pin: e.target.checked } })} /> Require Download Access PIN</label>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs mb-1">Per-IP Hourly Limit</label>
              <input type="number" className="tb-input" value={safety.rate_limit_per_ip_per_hour} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, rate_limit_per_ip_per_hour: Number(e.target.value) } })} />
            </div>
            <div>
              <label className="block text-xs mb-1">Access PIN</label>
              <input className="tb-input" value={safety.access_pin} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, access_pin: e.target.value } })} />
            </div>
            <div>
              <label className="block text-xs mb-1">Cloudflare Turnstile Secret</label>
              <input className="tb-input" value={safety.turnstile_secret_key} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, turnstile_secret_key: e.target.value } })} />
            </div>
          </div>
          <button onClick={async () => { await apiFetch('/admin/download-safety', { method: 'PUT', body: JSON.stringify(overview.download_safety) }); setMsg('Download protection settings updated.'); }} className="px-4 py-2 rounded-lg tb-btn-primary text-sm">Save Protection Settings</button>
        </div>
      )}

      {tab === 'branding' && (
        <div className="tb-glass rounded-2xl p-6 space-y-5">
          <h3 className="font-semibold">White-Label Branding Studio (Synced to Web UI & Windows/Linux/macOS Trays)</h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs mb-1">Brand Name</label>
              <input className="tb-input" value={branding.app_name} onChange={(e) => setOverview({ ...overview, branding: { ...branding, app_name: e.target.value } })} />
            </div>
            <div>
              <label className="block text-xs mb-1">Theme Override (Web UI + Endpoints)</label>
              <select className="tb-input" value={branding.theme_mode} onChange={(e) => setOverview({ ...overview, branding: { ...branding, theme_mode: e.target.value as any } })}>
                <option value="system">Follow OS Preference (Default)</option>
                <option value="light">Force Light Mode</option>
                <option value="dark">Force Dark Mode</option>
              </select>
            </div>
          </div>
          <div className="grid grid-cols-3 gap-4">
            <div><label className="block text-xs mb-1">Primary</label><input type="color" className="w-full h-10 rounded" value={branding.primary_color} onChange={(e) => setOverview({ ...overview, branding: { ...branding, primary_color: e.target.value } })} /></div>
            <div><label className="block text-xs mb-1">Accent</label><input type="color" className="w-full h-10 rounded" value={branding.accent_color} onChange={(e) => setOverview({ ...overview, branding: { ...branding, accent_color: e.target.value } })} /></div>
            <div><label className="block text-xs mb-1">Secondary</label><input type="color" className="w-full h-10 rounded" value={branding.secondary_color} onChange={(e) => setOverview({ ...overview, branding: { ...branding, secondary_color: e.target.value } })} /></div>
          </div>
          <div className="flex flex-wrap items-center gap-4">
            <label className="px-4 py-2 rounded-lg border border-sky-500/40 text-xs cursor-pointer">
              Upload Custom Logo / Tray Icon (PNG/JPG/WebP)
              <input
                type="file"
                accept="image/*"
                className="hidden"
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  if (!file) return;
                  const fd = new FormData();
                  fd.append('file', file);
                  const res = await apiFetch<{ branding: BrandingConfig }>('/admin/branding/logo', { method: 'POST', body: fd });
                  onBrandingChanged(res.branding);
                  setMsg('Custom logo uploaded & monochrome Light/Dark tray icons generated!');
                }}
              />
            </label>
            <button
              onClick={async () => {
                const updated = await apiFetch<BrandingConfig>('/admin/branding', { method: 'PUT', body: JSON.stringify(overview.branding) });
                onBrandingChanged(updated);
                setMsg('Branding pushed live to Web UI and connected endpoint trays!');
              }}
              className="px-4 py-2 rounded-lg tb-btn-primary text-sm font-medium"
            >
              Save & Push Branding
            </button>
          </div>
          <div className="grid grid-cols-2 gap-4 pt-2">
            <div className="p-4 rounded-xl bg-slate-100 text-slate-900 flex items-center gap-3">
              <img src={`/branding/tray-light.png?rev=${branding.revision}`} className="w-7 h-7" alt="Light tray" />
              <span className="text-xs font-medium">{branding.app_name} Light Tray Preview</span>
            </div>
            <div className="p-4 rounded-xl bg-slate-900 text-slate-100 flex items-center gap-3">
              <img src={`/branding/tray-dark.png?rev=${branding.revision}`} className="w-7 h-7" alt="Dark tray" />
              <span className="text-xs font-medium">{branding.app_name} Dark Tray Preview</span>
            </div>
          </div>
        </div>
      )}

      {tab === 'smtp' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h3 className="font-semibold">System SMTP Mailer Settings</h3>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={smtp.enabled} onChange={(e) => setOverview({ ...overview, smtp: { ...smtp, enabled: e.target.checked } })} /> Enable SMTP
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
            <input className="tb-input sm:col-span-2" placeholder="SMTP Host" value={smtp.host} onChange={(e) => setOverview({ ...overview, smtp: { ...smtp, host: e.target.value } })} />
            <input type="number" className="tb-input" value={smtp.port} onChange={(e) => setOverview({ ...overview, smtp: { ...smtp, port: Number(e.target.value) } })} />
            <select className="tb-input" value={smtp.tls_mode} onChange={(e) => setOverview({ ...overview, smtp: { ...smtp, tls_mode: e.target.value } })}>
              <option value="starttls">STARTTLS</option>
              <option value="smtps">SMTPS (465)</option>
              <option value="none">Plain</option>
            </select>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <input className="tb-input" placeholder="Username" value={smtp.username} onChange={(e) => setOverview({ ...overview, smtp: { ...smtp, username: e.target.value } })} />
            <input type="password" className="tb-input" placeholder="Password" value={smtp.password} onChange={(e) => setOverview({ ...overview, smtp: { ...smtp, password: e.target.value } })} />
            <input className="tb-input" placeholder="From Email" value={smtp.from_email} onChange={(e) => setOverview({ ...overview, smtp: { ...smtp, from_email: e.target.value } })} />
          </div>
          <div className="flex gap-2">
            <button onClick={async () => { await apiFetch('/admin/smtp', { method: 'PUT', body: JSON.stringify(overview.smtp) }); setMsg('SMTP saved.'); }} className="px-4 py-2 rounded-lg tb-btn-primary text-sm">Save SMTP</button>
            <input className="tb-input max-w-xs" placeholder="recipient@yourdomain.com" value={smtpTestRcpt} onChange={(e) => setSmtpTestRcpt(e.target.value)} />
            <button onClick={async () => { await apiFetch('/admin/smtp/test', { method: 'POST', body: JSON.stringify({ recipient: smtpTestRcpt }) }); setMsg('Test email sent!'); }} className="px-4 py-2 rounded-lg border border-sky-500/40 text-sm">Test Email</button>
          </div>
        </div>
      )}

      {tab === 'signing' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h3 className="font-semibold">Windows Executable Signing API (EV Authenticode)</h3>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={signing.enabled} onChange={(e) => setOverview({ ...overview, signing: { ...signing, enabled: e.target.checked } })} /> Enable Automatic PE Signing
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <input className="tb-input sm:col-span-2" value={signing.endpoint_url} onChange={(e) => setOverview({ ...overview, signing: { ...signing, endpoint_url: e.target.value } })} placeholder="https://signing.internal:5000" />
            <select className="tb-input" value={signing.auth_mode} onChange={(e) => setOverview({ ...overview, signing: { ...signing, auth_mode: e.target.value } })}>
              <option value="none">No Auth</option>
              <option value="bearer">Bearer Token</option>
              <option value="x_api_key">X-API-Key</option>
              <option value="custom_header">Custom Header</option>
            </select>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <input className="tb-input" type="password" placeholder="API Key (optional)" value={signing.api_key} onChange={(e) => setOverview({ ...overview, signing: { ...signing, api_key: e.target.value } })} />
            <input className="tb-input" placeholder="Custom Header" value={signing.custom_header} onChange={(e) => setOverview({ ...overview, signing: { ...signing, custom_header: e.target.value } })} />
            <input type="number" className="tb-input" placeholder="Timeout ms" value={signing.timeout_ms} onChange={(e) => setOverview({ ...overview, signing: { ...signing, timeout_ms: Number(e.target.value) } })} />
          </div>
          <div className="flex flex-wrap gap-4 text-xs">
            <label className="flex items-center gap-1.5"><input type="checkbox" checked={signing.auto_sign_downloads} onChange={(e) => setOverview({ ...overview, signing: { ...signing, auto_sign_downloads: e.target.checked } })} /> Sign Windows Downloads</label>
            <label className="flex items-center gap-1.5"><input type="checkbox" checked={signing.auto_resign_on_update} onChange={(e) => setOverview({ ...overview, signing: { ...signing, auto_resign_on_update: e.target.checked } })} /> Re-sign on Agent Slot Updates</label>
            <label className="flex items-center gap-1.5"><input type="checkbox" checked={signing.strict_verify} onChange={(e) => setOverview({ ...overview, signing: { ...signing, strict_verify: e.target.checked } })} /> Strict PKCS#7 PE Verification</label>
          </div>
          <div className="flex gap-2">
            <button onClick={async () => { await apiFetch('/admin/signing', { method: 'PUT', body: JSON.stringify(overview.signing) }); setMsg('Signing API config saved.'); }} className="px-4 py-2 rounded-lg tb-btn-primary text-sm">Save Signing Config</button>
            <button onClick={async () => { setSignTestRes(await apiFetch('/admin/signing/test-connection', { method: 'POST', body: JSON.stringify(overview.signing) })); }} className="px-4 py-2 rounded-lg border border-sky-500/40 text-sm">Test Connection</button>
          </div>
          {signTestRes && <pre className="text-xs p-3 rounded-lg bg-slate-900/70 text-slate-100">{JSON.stringify(signTestRes, null, 2)}</pre>}
        </div>
      )}

      {tab === 'backups' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <div className="flex justify-between items-center">
            <h3 className="font-semibold">AES-256-GCM Encrypted Backups & Restore</h3>
            <button onClick={async () => { await apiFetch('/admin/backups', { method: 'POST' }); loadAll(); setMsg('Encrypted backup created.'); }} className="px-4 py-2 rounded-lg tb-btn-primary text-sm">Create Backup Now</button>
          </div>
          <div className="flex gap-3 items-center text-xs">
            <label className="px-3 py-2 rounded-lg border border-sky-500/40 cursor-pointer">
              Restore from Backup File
              <input
                type="file"
                className="hidden"
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  if (!file) return;
                  const fd = new FormData();
                  fd.append('file', file);
                  await apiFetch('/admin/backups/restore', { method: 'POST', body: fd });
                  setMsg('Backup restored! Restart service to reload database state cleanly.');
                }}
              />
            </label>
          </div>
          {backups.map((b) => (
            <div key={b.id} className="p-3 rounded-xl border border-slate-500/20 flex items-center justify-between text-xs">
              <span>{b.filename} ({Math.round(b.size_bytes / 1024)} KB) · {b.trigger_type}</span>
              <a href={`/api/admin/backups/download/${b.filename}`} className="text-sky-400 hover:underline">Download</a>
            </div>
          ))}
        </div>
      )}

      {tab === 'updates' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h3 className="font-semibold">Dual-Channel Self-Updater & Per-OS Agent Slots</h3>
          <div className="flex flex-wrap gap-3 items-center">
            <select className="tb-input max-w-xs" value={updater.channel} onChange={(e) => setOverview({ ...overview, updater: { ...updater, channel: e.target.value } })}>
              <option value="stable">Stable (GitHub Releases + Release Notes)</option>
              <option value="alpha">Alpha (Latest main branch commit)</option>
            </select>
            <button onClick={async () => { await apiFetch('/admin/updates', { method: 'PUT', body: JSON.stringify(overview.updater) }); setMsg('Update preferences saved.'); }} className="px-3 py-2 rounded-lg border border-sky-500/40 text-xs">Save Update Policy</button>
            <button onClick={async () => { setUpdateCheckRes(await apiFetch('/admin/updates/check', { method: 'POST', body: JSON.stringify({ channel: overview.updater.channel }) })); }} className="px-4 py-2 rounded-lg tb-btn-primary text-xs font-medium">Check GitHub Updates</button>
          </div>
          <div className="p-3 rounded-xl border border-slate-500/20 space-y-2 text-xs">
            <div className="font-semibold">Per-OS GitHub Release Auto-Sync vs Manual Sync</div>
            <p className="opacity-75">Release packages may publish on different schedules per platform. Enable automatic sync per OS or sync manually; any platform whose release asset is not yet available keeps its current package.</p>
            <div className="flex flex-wrap gap-4 pt-1">
              <label className="flex items-center gap-1.5"><input type="checkbox" checked={!!updater.auto_sync_windows} onChange={(e) => setOverview({ ...overview, updater: { ...updater, auto_sync_windows: e.target.checked } })} /> Auto-sync Windows</label>
              <label className="flex items-center gap-1.5"><input type="checkbox" checked={!!updater.auto_sync_linux} onChange={(e) => setOverview({ ...overview, updater: { ...updater, auto_sync_linux: e.target.checked } })} /> Auto-sync Linux</label>
              <label className="flex items-center gap-1.5"><input type="checkbox" checked={!!updater.auto_sync_macos} onChange={(e) => setOverview({ ...overview, updater: { ...updater, auto_sync_macos: e.target.checked } })} /> Auto-sync macOS</label>
              <label className="flex items-center gap-1.5"><input type="checkbox" checked={!!updater.auto_push_mandatory_ota} onChange={(e) => setOverview({ ...overview, updater: { ...updater, auto_push_mandatory_ota: e.target.checked } })} /> Mandatory OTA push</label>
            </div>
            <div className="flex flex-wrap gap-2 pt-1">
              {(['all', 'windows', 'linux', 'macos'] as const).map((osKey) => (
                <button
                  key={osKey}
                  type="button"
                  onClick={async () => {
                    const r = await apiFetch<{ results: any[] }>('/admin/updates/sync', { method: 'POST', body: JSON.stringify({ os: osKey }) });
                    setSyncResults(r.results || []);
                    loadAll();
                  }}
                  className="px-3 py-1.5 rounded-lg border border-sky-500/40 hover:bg-sky-500/10 capitalize"
                >
                  Sync {osKey === 'all' ? 'All Slots' : osKey}
                </button>
              ))}
            </div>
            {syncResults.length > 0 && (
              <div className="space-y-1 pt-2">
                {syncResults.map((r, i) => (
                  <div key={i} className="font-mono text-[11px] opacity-85">{r.os}/{r.arch} · {r.status} · v{r.version} — {r.detail}</div>
                ))}
              </div>
            )}
          </div>
          {updateCheckRes && (
            <div className="p-4 rounded-xl border border-sky-500/30 text-xs space-y-1">
              <div><strong>Channel:</strong> {updateCheckRes.channel} · <strong>Latest:</strong> {updateCheckRes.latest_version}</div>
              <pre className="whitespace-pre-wrap opacity-80">{updateCheckRes.release_notes}</pre>
            </div>
          )}
          <div className="pt-2 border-t border-slate-500/20 space-y-2">
            <div className="text-xs font-semibold">Agent Binary Slots ({slots.length})</div>
            {slots.map((s) => (
              <div key={s.slot_key} className="p-2.5 rounded-lg border border-slate-500/20 flex items-center justify-between text-xs">
                <span>{s.os}/{s.arch} · v{s.version} {s.signed_pe ? '· Signed PE' : ''}</span>
                <button onClick={() => apiFetch(`/admin/agent-slots/${s.os}/${s.arch}/rollback`, { method: 'POST' }).then(loadAll)} className="text-amber-400 hover:underline">Roll Back Previous</button>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'oidc' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h3 className="font-semibold">Single Sign-On (OIDC) Providers</h3>
          <div className="p-3 rounded-xl bg-slate-500/10 border border-slate-500/20 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span>
              <strong>Redirect / Callback URI:</strong>{' '}
              <code className="font-mono select-all">{`${window.location.origin}/api/auth/oidc/callback`}</code>
            </span>
            <button
              type="button"
              onClick={() => {
                navigator.clipboard?.writeText(`${window.location.origin}/api/auth/oidc/callback`);
                setMsg('Copied OIDC Callback URI.');
              }}
              className="px-2.5 py-1 rounded border border-sky-500/40 hover:bg-sky-500/10"
            >
              Copy URI
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
            <input className="tb-input" placeholder="Provider Name" value={oidcName} onChange={(e) => setOidcName(e.target.value)} />
            <input className="tb-input" placeholder="https://sso.yourdomain.com/application/o/turnbuckle/" value={oidcIssuer} onChange={(e) => setOidcIssuer(e.target.value)} />
            <input className="tb-input" placeholder="Client ID" value={oidcClientId} onChange={(e) => setOidcClientId(e.target.value)} />
            <input className="tb-input" type="password" placeholder="Client Secret" value={oidcSecret} onChange={(e) => setOidcSecret(e.target.value)} />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
            <input className="tb-input" placeholder="Scopes (openid profile email)" value={oidcScopes} onChange={(e) => setOidcScopes(e.target.value)} />
            <input className="tb-input" placeholder="Group Claim (groups)" value={oidcGroupClaim} onChange={(e) => setOidcGroupClaim(e.target.value)} />
            <input className="tb-input" placeholder="Global Admin Group (optional)" value={oidcAdminGroup} onChange={(e) => setOidcAdminGroup(e.target.value)} />
            <input className="tb-input font-mono text-xs" placeholder='Tenant Group Map {"VPN-Users":"tenant-slug"}' value={oidcTenantMapJson} onChange={(e) => setOidcTenantMapJson(e.target.value)} />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <label className="flex items-center gap-2 text-xs">
              <input type="checkbox" checked={oidcRequireVerifiedEmail} onChange={(e) => setOidcRequireVerifiedEmail(e.target.checked)} />
              Require verified email claim (<code>email_verified = true</code>)
            </label>
            <button
              onClick={async () => {
                setErr(null);
                let parsedMap: Record<string, unknown> = {};
                try {
                  parsedMap = oidcTenantMapJson.trim() ? JSON.parse(oidcTenantMapJson) : {};
                } catch {
                  setErr('Tenant Group Map JSON (e.g. {"VPN-Users":"tenant-slug"})');
                  return;
                }
                await apiFetch('/admin/oidc', {
                  method: 'POST',
                  body: JSON.stringify({
                    name: oidcName,
                    issuer_url: oidcIssuer,
                    client_id: oidcClientId,
                    client_secret: oidcSecret,
                    scopes: oidcScopes,
                    group_claim: oidcGroupClaim,
                    admin_group: oidcAdminGroup,
                    tenant_group_map: parsedMap,
                    require_email_verified: oidcRequireVerifiedEmail,
                    enabled: true
                  })
                });
                setOidcIssuer('');
                setOidcClientId('');
                setOidcSecret('');
                setMsg('OIDC provider saved.');
                loadAll();
              }}
              className="px-4 py-2 rounded-lg tb-btn-primary text-sm"
            >
              Save OIDC Provider
            </button>
          </div>
          {oidcs.map((p) => (
            <div key={p.id} className="p-3 rounded-xl border border-slate-500/20 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div>
                <div><strong>{p.name}</strong> · <code>{p.issuer_url}</code></div>
                <div className="opacity-70 mt-0.5">
                  Claim: <code>{p.group_claim}</code> · Admin Group: <code>{p.admin_group || '-'}</code> · Tenant Map: <code>{JSON.stringify(p.tenant_group_map || {})}</code> · Verified Email: {p.require_email_verified ? 'Required' : 'Optional'}
                </div>
              </div>
              <button onClick={() => apiFetch(`/admin/oidc/${p.id}`, { method: 'DELETE' }).then(loadAll)} className="text-red-400">Delete</button>
            </div>
          ))}

          <div className="pt-4 border-t border-slate-500/20 space-y-3">
            <h4 className="font-semibold text-sm">SCIM 2.0 Provisioning & De-Provisioning (<code>/scim/v2</code>)</h4>
            <div className="flex flex-wrap gap-2 items-center">
              <input className="tb-input max-w-xs" placeholder="Token Label (e.g. Directory SCIM)" value={scimTokName} onChange={(e) => setScimTokName(e.target.value)} />
              <button
                type="button"
                onClick={async () => {
                  const res = await apiFetch<{ plaintext_token: string }>('/admin/scim/tokens', { method: 'POST', body: JSON.stringify({ name: scimTokName }) });
                  setNewScimToken(res.plaintext_token);
                  loadAll();
                }}
                className="px-3 py-2 rounded-lg tb-btn-primary text-xs"
              >
                Create SCIM Token
              </button>
            </div>
            {newScimToken && (
              <div className="p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-xs font-mono break-all">
                New SCIM Bearer Token (shown once): {newScimToken}
              </div>
            )}
            {scimTokens.map((t) => (
              <div key={t.id} className="p-2.5 rounded-lg border border-slate-500/20 flex items-center justify-between text-xs">
                <span><strong>{t.name}</strong> · {t.revoked_at ? 'Revoked' : 'Active'}</span>
                {!t.revoked_at && (
                  <button onClick={() => apiFetch(`/admin/scim/tokens/${t.id}`, { method: 'DELETE' }).then(loadAll)} className="text-red-400">Revoke</button>
                )}
              </div>
            ))}
          </div>

          {overview.security && (
            <div className="pt-4 border-t border-slate-500/20 space-y-3">
              <h4 className="font-semibold text-sm">Admin Step-Up MFA & Prometheus <code>/metrics</code></h4>
              <div className="flex flex-wrap gap-3 items-center text-xs">
                <label className="flex items-center gap-2">
                  <input type="checkbox" checked={!!overview.security.require_admin_step_up_mfa} onChange={(e) => setOverview({ ...overview, security: { ...overview.security, require_admin_step_up_mfa: e.target.checked } })} />
                  Require fresh Step-Up TOTP MFA for sensitive System Admin actions
                </label>
                <input className="tb-input max-w-xs" type="password" placeholder="Prometheus Bearer Token (optional)" value={overview.security.metrics_token || ''} onChange={(e) => setOverview({ ...overview, security: { ...overview.security, metrics_token: e.target.value } })} />
                <button
                  type="button"
                  onClick={async () => {
                    await apiFetch('/admin/security', { method: 'PUT', body: JSON.stringify(overview.security) });
                    setMsg('Security policy updated.');
                    loadAll();
                  }}
                  className="px-3 py-2 rounded-lg tb-btn-primary text-xs"
                >
                  Save Security Policy
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'audit' && auditResp && (
        <div className="tb-glass rounded-2xl p-6 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold">Global Cryptographic Audit Log</h3>
            <span className={`px-3 py-1 rounded-full text-xs font-medium ${auditResp.chain_valid ? 'bg-emerald-500/20 text-emerald-400' : 'bg-red-500/20 text-red-400'}`}>
              HMAC-SHA256 Chain: {auditResp.chain_valid ? `VALID (${auditResp.verified_count} entries)` : 'BROKEN'}
            </span>
          </div>
          {auditResp.logs.map((a) => (
            <div key={a.id} className="p-2.5 rounded-lg border border-slate-500/20 flex flex-wrap justify-between text-xs">
              <span><strong>{a.action}</strong> · {a.actor_email || 'system'} · {a.target_type} ({a.target_id || '-'})</span>
              <span className="font-mono opacity-65">#{a.seq} · {a.created_at}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
