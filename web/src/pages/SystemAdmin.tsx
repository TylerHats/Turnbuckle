import React, { useEffect, useRef, useState } from 'react';
import {
  Building2, GitMerge, Radio, ShieldCheck, Palette, Mail, FileSignature, HardDrive, RefreshCw, KeyRound, Activity, Download, Upload, Server, Terminal
} from 'lucide-react';
import { ApiError, apiFetch, csvCell } from '../api';
import type { BrandingConfig, DeviceRecord, LocalIpcConfig, ProxySettings, RelayNetworkConfig, TenantRecord, TrayDesignConfig } from '../types';
import { VisualOrCodeEditor } from '../components/VisualOrCodeEditor';
import { ModalDialog } from '../components/ModalDialog';
import { ConfirmDialog } from '../components/ConfirmDialog';

const DEFAULT_LOCAL_IPC: LocalIpcConfig = {
  enabled: false,
  pipe_name: '\\\\.\\pipe\\TurnBuckle\\v1\\ipc',
  socket_path: '/run/turnbuckle/v1/ipc.sock',
  allowed_groups: ['Authenticated Users'],
  unix_group: 'turnbuckle',
  allow_check_target: true,
  max_clients: 32,
  revision: 1
};

const DEFAULT_TRAY_DESIGN: TrayDesignConfig = {
  show_tenant_switcher: true,
  show_exit_nodes: true,
  show_telemetry: true,
  show_portal_link: true,
  show_admin_link_for_admins: true,
  custom_links: [],
  header_template: '{app_name} — {status}',
  accent_color: null
};

interface Props {
  onBrandingChanged: (b: BrandingConfig) => void;
  onTenantsChanged: () => void;
}

export const SystemAdmin: React.FC<Props> = ({ onBrandingChanged, onTenantsChanged }) => {
  const [tab, setTab] = useState<'tenants' | 'bridges' | 'relay' | 'ipc' | 'safety' | 'branding' | 'smtp' | 'signing' | 'backups' | 'updates' | 'oidc' | 'audit'>('tenants');
  const [confirmState, setConfirmState] = useState<{ open: boolean; title: string; description: string; onConfirm: () => void }>({
    open: false,
    title: '',
    description: '',
    onConfirm: () => {}
  });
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
  const [bridgeScope, setBridgeScope] = useState<'tenant' | 'device'>('tenant');
  const [bridgeSrc, setBridgeSrc] = useState('');
  const [bridgeDst, setBridgeDst] = useState('');
  const [bridgeSrcDeviceId, setBridgeSrcDeviceId] = useState('');
  const [bridgeDstDeviceId, setBridgeDstDeviceId] = useState('');
  const [bridgeSrcDevices, setBridgeSrcDevices] = useState<DeviceRecord[]>([]);
  const [bridgeDstDevices, setBridgeDstDevices] = useState<DeviceRecord[]>([]);
  const [bridgeAllowedPorts, setBridgeAllowedPorts] = useState('*');
  const [bridgeMins, setBridgeMins] = useState<number>(60);
  const [bridgeBi, setBridgeBi] = useState(true);

  const [stepUpOpen, setStepUpOpen] = useState(false);
  const [stepUpCode, setStepUpCode] = useState('');
  const pendingRetryRef = useRef<(() => Promise<void>) | null>(null);

  const [relayTest, setRelayTest] = useState<any>(null);
  const [smtpTestRcpt, setSmtpTestRcpt] = useState('');
  const [signTestRes, setSignTestRes] = useState<any>(null);
  const [backupInspectRes, setBackupInspectRes] = useState<any>(null);
  const [slotUploadOs, setSlotUploadOs] = useState('linux');
  const [slotUploadArch, setSlotUploadArch] = useState('amd64');
  const [slotUploadVersion, setSlotUploadVersion] = useState('');
  const [slotUploadChannel, setSlotUploadChannel] = useState('stable');
  const [auditSearch, setAuditSearch] = useState('');
  const [auditActionFilter, setAuditActionFilter] = useState('');
  const [auditPage, setAuditPage] = useState(1);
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

  async function runWithStepUp(action: () => Promise<void>) {
    setErr(null);
    try {
      await action();
    } catch (e: any) {
      if (e instanceof ApiError && e.code === 'step_up_mfa_required') {
        pendingRetryRef.current = action;
        setStepUpOpen(true);
        return;
      }
      setErr(e?.message || 'Action failed');
    }
  }

  async function submitStepUp(e: React.FormEvent) {
    e.preventDefault();
    if (!stepUpCode.trim()) return;
    setErr(null);
    try {
      await apiFetch('/auth/step-up', {
        method: 'POST',
        body: JSON.stringify({ code: stepUpCode.trim() })
      });
      setStepUpOpen(false);
      setStepUpCode('');
      const retry = pendingRetryRef.current;
      pendingRetryRef.current = null;
      if (retry) await retry();
    } catch (e: any) {
      setErr(e?.message || 'Step-up MFA verification failed');
    }
  }

  async function loadAll() {
    const [ov, tn, br, bk, sl, oi, sc, au] = await Promise.all([
      apiFetch<any>('/admin/overview'),
      apiFetch<TenantRecord[]>('/tenants'),
      apiFetch<any[]>('/admin/bridges').catch((e) => {
        if (e instanceof ApiError && e.code === 'step_up_mfa_required') throw e;
        return [];
      }),
      apiFetch<any[]>('/admin/backups').catch((e) => {
        if (e instanceof ApiError && e.code === 'step_up_mfa_required') throw e;
        return [];
      }),
      apiFetch<any[]>('/admin/agent-slots'),
      apiFetch<any[]>('/admin/oidc').catch((e) => {
        if (e instanceof ApiError && e.code === 'step_up_mfa_required') throw e;
        return [];
      }),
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
    } else if (tn.length === 1 && !bridgeSrc) {
      setBridgeSrc(tn[0].id);
      setBridgeDst(tn[0].id);
    }
  }

  useEffect(() => {
    runWithStepUp(loadAll);
  }, []);

  useEffect(() => {
    if (bridgeScope !== 'device') return;
    const unwrapDevices = (list: any[]): DeviceRecord[] =>
      (Array.isArray(list) ? list : []).map((item: any) => (item?.device ? item.device : item));
    if (bridgeSrc) {
      apiFetch<any[]>(`/tenants/${bridgeSrc}/devices`)
        .then((raw) => {
          const list = unwrapDevices(raw);
          setBridgeSrcDevices(list);
          setBridgeSrcDeviceId(list[0]?.id || '');
        })
        .catch(() => {
          setBridgeSrcDevices([]);
          setBridgeSrcDeviceId('');
        });
    }
    if (bridgeDst) {
      apiFetch<any[]>(`/tenants/${bridgeDst}/devices`)
        .then((raw) => {
          const list = unwrapDevices(raw);
          setBridgeDstDevices(list);
          setBridgeDstDeviceId(list[0]?.id || '');
        })
        .catch(() => {
          setBridgeDstDevices([]);
          setBridgeDstDeviceId('');
        });
    }
  }, [bridgeScope, bridgeSrc, bridgeDst]);

  const stepUpModal = (
    <ModalDialog
      open={stepUpOpen}
      title="Admin Step-Up MFA Verification"
      description="This administrative operation requires a fresh TOTP authenticator verification."
      onClose={() => { setStepUpOpen(false); setStepUpCode(''); pendingRetryRef.current = null; }}
    >
      <form onSubmit={submitStepUp} className="space-y-3">
        <input
          autoFocus
          className="tb-input font-mono tracking-widest text-center"
          value={stepUpCode}
          onChange={(e) => setStepUpCode(e.target.value)}
          placeholder="6-digit TOTP code"
          maxLength={10}
          required
        />
        <div className="flex justify-end gap-2">
          <button type="button" onClick={() => { setStepUpOpen(false); pendingRetryRef.current = null; }} className="px-3 py-1.5 rounded-lg border border-slate-500/30 text-xs">Cancel</button>
          <button type="submit" className="px-4 py-1.5 rounded-lg tb-btn-primary text-xs font-medium">Verify & Continue</button>
        </div>
      </form>
    </ModalDialog>
  );

  // Keep Step-Up MFA dialog mounted while !overview to prevent lockout deadlock on initial load.
  if (!overview) {
    return (
      <div className="p-8 space-y-3">
        {err && (
          <div className="p-3 rounded-lg bg-red-500/15 border border-red-500/40 text-red-600 dark:text-red-400 text-xs flex items-center justify-between gap-2">
            <span>{err}</span>
            <button type="button" onClick={() => runWithStepUp(loadAll)} className="px-2.5 py-1 rounded bg-red-600 text-white font-medium">Retry</button>
          </div>
        )}
        <div className="text-sm opacity-75">Loading System Administration...</div>
        {stepUpModal}
      </div>
    );
  }

  const proxySettings: ProxySettings = overview.proxy || {
    public_url: window.location.origin,
    trusted_proxies: [],
    behind_reverse_proxy: false
  };
  const relay: RelayNetworkConfig = overview.relay;
  const localIpc: LocalIpcConfig = { ...DEFAULT_LOCAL_IPC, ...(overview.ipc || {}) };
  const branding: BrandingConfig = {
    ...overview.branding,
    tray_design: { ...DEFAULT_TRAY_DESIGN, ...(overview.branding?.tray_design || {}) }
  };
  const safety = overview.download_safety;
  const smtp = overview.smtp;
  const signing = overview.signing;
  const backupSchedule = overview.backup_schedule || {};
  const updater = overview.updater;
  const siem = overview.siem || {
    webhook_enabled: false,
    webhook_url: '',
    webhook_format: 'json',
    webhook_secret: '',
    smtp_alerts_enabled: false,
    smtp_alert_recipients: [],
    alert_events: []
  };

  const nav = [
    { id: 'tenants', label: 'Tenants', icon: Building2 },
    { id: 'bridges', label: 'Cross-Tenant Bridges', icon: GitMerge },
    { id: 'relay', label: 'STUN/TURN/Relay', icon: Radio },
    { id: 'ipc', label: 'Local IPC', icon: Terminal },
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
              onClick={() => { setTab(n.id); setMsg(null); setErr(null); }}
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
                <button
                  type="button"
                  onClick={() => setConfirmState({
                    open: true,
                    title: 'Delete Tenant',
                    description: `Permanently delete tenant "${t.name}" (${t.slug}) and disconnect all its endpoints? This cannot be undone.`,
                    onConfirm: () => runWithStepUp(async () => {
                      await apiFetch(`/tenants/${t.id}`, { method: 'DELETE' });
                      setMsg(`Deleted tenant ${t.name}.`);
                      onTenantsChanged();
                      await loadAll();
                    })
                  })}
                  className="text-xs text-red-400 hover:underline"
                >
                  Delete
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'bridges' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h3 className="font-semibold">Cross-Tenant Bridges (Tenant or Device Scoped, Temporary or Permanent)</h3>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <input className="tb-input" placeholder="Bridge Name" value={bridgeName} onChange={(e) => setBridgeName(e.target.value)} />
            <select className="tb-input" value={bridgeScope} onChange={(e) => setBridgeScope(e.target.value as 'tenant' | 'device')}>
              <option value="tenant">Tenant-Wide Bridge</option>
              <option value="device">Device-to-Device Bridge</option>
            </select>
            <input className="tb-input font-mono text-xs" placeholder="Allowed Ports (e.g. * or 443,5432)" value={bridgeAllowedPorts} onChange={(e) => setBridgeAllowedPorts(e.target.value)} />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
            <select className="tb-input" value={bridgeSrc} onChange={(e) => setBridgeSrc(e.target.value)}>
              {tenants.map((t) => <option key={t.id} value={t.id}>From Tenant: {t.name}</option>)}
            </select>
            <select className="tb-input" value={bridgeDst} onChange={(e) => setBridgeDst(e.target.value)}>
              {tenants.map((t) => <option key={t.id} value={t.id}>To Tenant: {t.name}</option>)}
            </select>
            <input type="number" className="tb-input" placeholder="Minutes (0=perm)" value={bridgeMins} onChange={(e) => setBridgeMins(Number(e.target.value))} />
            <button
              onClick={() => runWithStepUp(async () => {
                await apiFetch('/admin/bridges', {
                  method: 'POST',
                  body: JSON.stringify({
                    name: bridgeName || 'Cross-Tenant Bridge',
                    scope: bridgeScope,
                    src_tenant_id: bridgeSrc,
                    src_device_id: bridgeScope === 'device' ? (bridgeSrcDeviceId || null) : null,
                    dst_tenant_id: bridgeDst,
                    dst_device_id: bridgeScope === 'device' ? (bridgeDstDeviceId || null) : null,
                    bidirectional: bridgeBi,
                    allowed_ports: bridgeAllowedPorts.split(',').map((s) => s.trim()).filter(Boolean),
                    duration_minutes: bridgeMins > 0 ? bridgeMins : null
                  })
                });
                setMsg('Cross-tenant bridge created.');
                await loadAll();
              })}
              className="px-3 py-2 rounded-lg tb-btn-primary text-xs font-medium"
            >
              Create Bridge
            </button>
          </div>
          {bridgeScope === 'device' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <select className="tb-input text-xs" value={bridgeSrcDeviceId} onChange={(e) => setBridgeSrcDeviceId(e.target.value)}>
                <option value="">Select Source Device...</option>
                {bridgeSrcDevices.map((d) => <option key={d.id} value={d.id}>{d.name} ({d.overlay_ip})</option>)}
              </select>
              <select className="tb-input text-xs" value={bridgeDstDeviceId} onChange={(e) => setBridgeDstDeviceId(e.target.value)}>
                <option value="">Select Destination Device...</option>
                {bridgeDstDevices.map((d) => <option key={d.id} value={d.id}>{d.name} ({d.overlay_ip})</option>)}
              </select>
            </div>
          )}
          <label className="flex items-center gap-2 text-xs">
            <input type="checkbox" checked={bridgeBi} onChange={(e) => setBridgeBi(e.target.checked)} /> Bidirectional traffic
          </label>
          {bridges.map((b) => (
            <div key={b.id} className="p-3 rounded-xl border border-slate-500/20 flex items-center justify-between text-xs">
              <span><strong>{b.name}</strong> · {b.scope} · Ports: {(b.allowed_ports || ['*']).join(',')} · {b.expires_at ? `Expires: ${b.expires_at}` : 'Permanent'}</span>
              <button
                type="button"
                onClick={() => setConfirmState({
                  open: true,
                  title: 'Delete Cross-Tenant Bridge',
                  description: `Remove bridge "${b.name}"? Connected peers will lose bridged routes immediately.`,
                  onConfirm: () => runWithStepUp(async () => { await apiFetch(`/admin/bridges/${b.id}`, { method: 'DELETE' }); await loadAll(); })
                })}
                className="text-red-600 dark:text-red-400 hover:underline"
              >
                Delete
              </button>
            </div>
          ))}
        </div>
      )}

      {tab === 'relay' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <VisualOrCodeEditor
            title="Built-in STUN/STUNS/TURN/TURNS & HTTPS/WSS Relay Module"
            value={relay}
            onChange={(next) => setOverview({ ...overview, relay: next })}
          >
            <div className="space-y-4">
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={relay.builtin_relay_enabled}
                  onChange={(e) => setOverview({ ...overview, relay: { ...relay, builtin_relay_enabled: e.target.checked } })}
                />
                Enable Built-in STUN/STUNS/TURN/TURNS (disable server-wide to point agents at External Coturn)
              </label>
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
                <div>
                  <label className="block mb-1 opacity-75">Public Host</label>
                  <input className="tb-input" value={relay.public_host} onChange={(e) => setOverview({ ...overview, relay: { ...relay, public_host: e.target.value } })} placeholder="vpn.example.com" />
                </div>
                <div>
                  <label className="block mb-1 opacity-75">STUN Port (UDP/TCP)</label>
                  <input type="number" className="tb-input" value={relay.stun_port} onChange={(e) => setOverview({ ...overview, relay: { ...relay, stun_port: Number(e.target.value) } })} />
                </div>
                <div>
                  <label className="block mb-1 opacity-75">STUNS Port (TLS)</label>
                  <input type="number" className="tb-input" value={relay.stuns_port} onChange={(e) => setOverview({ ...overview, relay: { ...relay, stuns_port: Number(e.target.value) } })} />
                </div>
                <div>
                  <label className="block mb-1 opacity-75">TURN Port (UDP)</label>
                  <input type="number" className="tb-input" value={relay.turn_port} onChange={(e) => setOverview({ ...overview, relay: { ...relay, turn_port: Number(e.target.value) } })} />
                </div>
                <div>
                  <label className="block mb-1 opacity-75">TURNS Port (TLS)</label>
                  <input type="number" className="tb-input" value={relay.turns_port} onChange={(e) => setOverview({ ...overview, relay: { ...relay, turns_port: Number(e.target.value) } })} />
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                <label className="flex items-center gap-2">
                  <input type="checkbox" checked={relay.wss_relay_enabled} onChange={(e) => setOverview({ ...overview, relay: { ...relay, wss_relay_enabled: e.target.checked } })} />
                  Enable HTTPS/WSS Relay Fallback
                </label>
                <input className="tb-input" value={relay.wss_relay_path} onChange={(e) => setOverview({ ...overview, relay: { ...relay, wss_relay_path: e.target.value } })} placeholder="/ws/relay" />
              </div>
              {!relay.builtin_relay_enabled && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div>
                    <label className="block mb-1">External STUN URLs (comma-separated)</label>
                    <input className="tb-input font-mono" value={(relay.external_stun_urls || []).join(', ')} onChange={(e) => setOverview({ ...overview, relay: { ...relay, external_stun_urls: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) } })} placeholder="stun:coturn.example.com:3478" />
                  </div>
                  <div>
                    <label className="block mb-1">External TURN URLs (comma-separated)</label>
                    <input className="tb-input font-mono" value={(relay.external_turn_urls || []).join(', ')} onChange={(e) => setOverview({ ...overview, relay: { ...relay, external_turn_urls: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) } })} placeholder="turns:coturn.example.com:5349" />
                  </div>
                </div>
              )}
            </div>
          </VisualOrCodeEditor>
          <div className="flex gap-3">
            <button onClick={() => runWithStepUp(async () => { await apiFetch('/admin/relay', { method: 'PUT', body: JSON.stringify(overview.relay) }); setMsg('Relay settings saved & synced to agents.'); })} className="px-4 py-2 rounded-lg tb-btn-primary text-sm">Save & Sync Agents</button>
            <button onClick={async () => { setRelayTest(await apiFetch('/admin/relay/self-test', { method: 'POST' })); }} className="px-4 py-2 rounded-lg border border-sky-500/40 text-sm">Run Live Self-Tests</button>
          </div>
          {relayTest && <pre className="text-xs p-3 rounded-lg bg-slate-900/70 text-slate-100 overflow-x-auto">{JSON.stringify(relayTest, null, 2)}</pre>}

          <div className="pt-4 border-t border-slate-500/20 space-y-4">
            <VisualOrCodeEditor
              title="Reverse Proxy & Public URL"
              description="Configure the canonical public HTTPS URL (used for OIDC callbacks, enrollment links, and password resets) and trusted proxy CIDRs for client IP extraction."
              value={proxySettings}
              onChange={(next) => setOverview({ ...overview, proxy: next })}
            >
              <div className="space-y-3 text-xs">
                <div>
                  <label className="block mb-1">Public Base URL</label>
                  <input
                    className="tb-input font-mono"
                    value={proxySettings.public_url}
                    onChange={(e) => setOverview({ ...overview, proxy: { ...proxySettings, public_url: e.target.value } })}
                    placeholder="https://vpn.example.com"
                  />
                </div>
                <div>
                  <label className="block mb-1">Trusted Proxy CIDRs (comma-separated)</label>
                  <input
                    className="tb-input font-mono"
                    value={(proxySettings.trusted_proxies || []).join(', ')}
                    onChange={(e) => setOverview({
                      ...overview,
                      proxy: {
                        ...proxySettings,
                        trusted_proxies: e.target.value.split(',').map((s) => s.trim()).filter(Boolean)
                      }
                    })}
                    placeholder="127.0.0.1/32, 10.0.0.0/8"
                  />
                </div>
                <div className="flex flex-wrap gap-4">
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={!!proxySettings.behind_reverse_proxy}
                      onChange={(e) => setOverview({ ...overview, proxy: { ...proxySettings, behind_reverse_proxy: e.target.checked } })}
                    />
                    Running behind reverse proxy (trust forwarded headers from listed CIDRs)
                  </label>
                </div>
              </div>
            </VisualOrCodeEditor>
            <button
              type="button"
              onClick={() => runWithStepUp(async () => {
                const updated = await apiFetch<ProxySettings>('/admin/proxy', {
                  method: 'PUT',
                  body: JSON.stringify(proxySettings)
                });
                setOverview({ ...overview, proxy: updated });
                setMsg('Reverse proxy & public URL settings saved.');
              })}
              className="px-4 py-2 rounded-lg tb-btn-primary text-xs font-medium"
            >
              Save Proxy Settings
            </button>
          </div>
        </div>
      )}

      {tab === 'safety' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <VisualOrCodeEditor
            title="Public Download Protection"
            description="Rate limiting, bot verification, Turnstile, access PINs, and CIDR allow/block lists."
            value={safety}
            onChange={(next) => setOverview({ ...overview, download_safety: next })}
          >
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 text-sm">
                <label className="flex items-center gap-2"><input type="checkbox" checked={safety.public_downloads_enabled} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, public_downloads_enabled: e.target.checked } })} /> Public Downloads Enabled</label>
                <label className="flex items-center gap-2"><input type="checkbox" checked={safety.require_altcha_pow} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, require_altcha_pow: e.target.checked } })} /> ALTCHA PoW Verification</label>
                <label className="flex items-center gap-2"><input type="checkbox" checked={safety.require_turnstile} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, require_turnstile: e.target.checked } })} /> Cloudflare Turnstile</label>
                <label className="flex items-center gap-2"><input type="checkbox" checked={safety.require_access_pin} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, require_access_pin: e.target.checked } })} /> Require Access PIN</label>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-xs mb-1">Per-IP Hourly Limit</label>
                  <input type="number" className="tb-input" value={safety.rate_limit_per_ip_per_hour} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, rate_limit_per_ip_per_hour: Number(e.target.value) } })} />
                </div>
                <div>
                  <label className="block text-xs mb-1">Max Concurrent Streams</label>
                  <input type="number" className="tb-input" value={safety.global_max_concurrent_streams ?? 20} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, global_max_concurrent_streams: Number(e.target.value) } })} />
                </div>
                <div>
                  <label className="block text-xs mb-1">ALTCHA Difficulty Max Number</label>
                  <input type="number" className="tb-input" value={safety.altcha_max_number ?? 25000} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, altcha_max_number: Number(e.target.value) } })} />
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-xs mb-1">Access PIN</label>
                  <input type="password" className="tb-input" value={safety.access_pin} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, access_pin: e.target.value } })} />
                </div>
                <div>
                  <label className="block text-xs mb-1">Turnstile Site Key</label>
                  <input className="tb-input font-mono text-xs" value={safety.turnstile_site_key || ''} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, turnstile_site_key: e.target.value } })} />
                </div>
                <div>
                  <label className="block text-xs mb-1">Turnstile Secret Key</label>
                  <input className="tb-input font-mono text-xs" type="password" value={safety.turnstile_secret_key} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, turnstile_secret_key: e.target.value } })} />
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="block mb-1">IP Allowlist CIDRs (comma-separated)</label>
                  <input className="tb-input font-mono" value={(safety.ip_allowlist || []).join(', ')} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, ip_allowlist: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) } })} placeholder="203.0.113.0/24" />
                </div>
                <div>
                  <label className="block mb-1">IP Blocklist CIDRs (comma-separated)</label>
                  <input className="tb-input font-mono" value={(safety.ip_blocklist || []).join(', ')} onChange={(e) => setOverview({ ...overview, download_safety: { ...safety, ip_blocklist: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) } })} />
                </div>
              </div>
            </div>
          </VisualOrCodeEditor>
          <button onClick={() => runWithStepUp(async () => { await apiFetch('/admin/download-safety', { method: 'PUT', body: JSON.stringify(overview.download_safety) }); setMsg('Download protection settings updated.'); })} className="px-4 py-2 rounded-lg tb-btn-primary text-sm">Save Protection Settings</button>
        </div>
      )}

      {tab === 'branding' && (
        <div className="tb-glass rounded-2xl p-6 space-y-5">
          <VisualOrCodeEditor
            title="White-Label Branding & Dynamic Tray Studio"
            description="Synced live to the Web Portal and Windows, Linux, and macOS endpoint tray apps."
            value={branding}
            onChange={(next) => setOverview({ ...overview, branding: next })}
          >
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs mb-1">Brand Name</label>
                  <input className="tb-input" value={branding.app_name} onChange={(e) => setOverview({ ...overview, branding: { ...branding, app_name: e.target.value } })} />
                </div>
                <div>
                  <label className="block text-xs mb-1">Tagline</label>
                  <input className="tb-input" value={branding.tagline} onChange={(e) => setOverview({ ...overview, branding: { ...branding, tagline: e.target.value } })} />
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

              <div className="p-4 rounded-xl border border-slate-500/20 space-y-3">
                <div className="text-xs font-semibold uppercase tracking-wide opacity-75">Endpoint Tray Menu & Personalized Design</div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div>
                    <label className="block mb-1">Header Template (supports {'{app_name}'}, {'{status}'}, {'{tenant}'}, {'{user}'})</label>
                    <input className="tb-input font-mono" value={branding.tray_design?.header_template || ''} onChange={(e) => setOverview({ ...overview, branding: { ...branding, tray_design: { ...(branding.tray_design || DEFAULT_TRAY_DESIGN), header_template: e.target.value } } })} />
                  </div>
                  <div>
                    <label className="block mb-1">Tray Accent Override (hex optional)</label>
                    <input className="tb-input font-mono" placeholder="#0EA5E9" value={branding.tray_design?.accent_color || ''} onChange={(e) => setOverview({ ...overview, branding: { ...branding, tray_design: { ...(branding.tray_design || DEFAULT_TRAY_DESIGN), accent_color: e.target.value.trim() || null } } })} />
                  </div>
                </div>
                <div className="flex flex-wrap gap-4 text-xs">
                  {[
                    ['show_tenant_switcher', 'Tenant Switcher'],
                    ['show_exit_nodes', 'Exit Node Menu'],
                    ['show_telemetry', 'Live Telemetry Item'],
                    ['show_portal_link', 'Web Portal Link'],
                    ['show_admin_link_for_admins', 'Admin Link (Admins Only)']
                  ].map(([key, label]) => (
                    <label key={key} className="flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={Boolean((branding.tray_design as any)?.[key])}
                        onChange={(e) => setOverview({ ...overview, branding: { ...branding, tray_design: { ...(branding.tray_design || DEFAULT_TRAY_DESIGN), [key]: e.target.checked } } })}
                      />
                      {label}
                    </label>
                  ))}
                </div>
                <div className="space-y-2 pt-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium">Custom Tray Links</span>
                    <button
                      type="button"
                      onClick={() => setOverview({
                        ...overview,
                        branding: {
                          ...branding,
                          tray_design: {
                            ...(branding.tray_design || DEFAULT_TRAY_DESIGN),
                            custom_links: [...(branding.tray_design?.custom_links || []), { label: 'Support Portal', url: '' }]
                          }
                        }
                      })}
                      className="px-2.5 py-1 rounded border border-sky-500/40 hover:bg-sky-500/10"
                    >
                      + Add Link
                    </button>
                  </div>
                  {(branding.tray_design?.custom_links || []).map((lnk, idx) => (
                    <div key={idx} className="grid grid-cols-1 sm:grid-cols-5 gap-2">
                      <input
                        className="tb-input sm:col-span-2 text-xs"
                        placeholder="Label"
                        value={lnk.label}
                        onChange={(e) => {
                          const next = [...(branding.tray_design?.custom_links || [])];
                          next[idx] = { ...lnk, label: e.target.value };
                          setOverview({ ...overview, branding: { ...branding, tray_design: { ...(branding.tray_design || DEFAULT_TRAY_DESIGN), custom_links: next } } });
                        }}
                      />
                      <input
                        className="tb-input sm:col-span-2 text-xs font-mono"
                        placeholder="https://helpdesk.yourdomain.com"
                        value={lnk.url}
                        onChange={(e) => {
                          const next = [...(branding.tray_design?.custom_links || [])];
                          next[idx] = { ...lnk, url: e.target.value };
                          setOverview({ ...overview, branding: { ...branding, tray_design: { ...(branding.tray_design || DEFAULT_TRAY_DESIGN), custom_links: next } } });
                        }}
                      />
                      <button
                        type="button"
                        onClick={() => {
                          const next = (branding.tray_design?.custom_links || []).filter((_, i) => i !== idx);
                          setOverview({ ...overview, branding: { ...branding, tray_design: { ...(branding.tray_design || DEFAULT_TRAY_DESIGN), custom_links: next } } });
                        }}
                        className="text-xs text-red-400 hover:underline"
                      >
                        Remove
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </VisualOrCodeEditor>
          <div className="flex flex-wrap items-center gap-4">
            <label className="px-4 py-2 rounded-lg border border-sky-500/40 text-xs cursor-pointer">
              Upload Custom Logo / Tray Icon (PNG/JPG/WebP)
              <input
                type="file"
                accept="image/*"
                className="hidden"
                onChange={async (e) => {
                  const input = e.currentTarget;
                  const file = input.files?.[0];
                  if (!file) return;
                  const fd = new FormData();
                  fd.append('file', file);
                  await runWithStepUp(async () => {
                    const res = await apiFetch<{ branding: BrandingConfig }>('/admin/branding/logo', { method: 'POST', body: fd });
                    onBrandingChanged(res.branding);
                    setOverview({ ...overview, branding: res.branding });
                    setMsg('Custom logo uploaded & monochrome Light/Dark tray icons generated!');
                  });
                  input.value = '';
                }}
              />
            </label>
            <button
              onClick={() => runWithStepUp(async () => {
                const updated = await apiFetch<BrandingConfig>('/admin/branding', { method: 'PUT', body: JSON.stringify(branding) });
                onBrandingChanged(updated);
                setOverview({ ...overview, branding: updated });
                setMsg('Branding & tray layout pushed live to Web UI and connected endpoints!');
              })}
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
          <VisualOrCodeEditor
            title="Windows Executable Signing API (EV Authenticode)"
            value={signing}
            onChange={(next) => setOverview({ ...overview, signing: next })}
          >
            <div className="space-y-4">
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
                <label className="flex items-center gap-1.5"><input type="checkbox" checked={!!signing.allow_self_signed} onChange={(e) => setOverview({ ...overview, signing: { ...signing, allow_self_signed: e.target.checked } })} /> Allow Self-Signed TLS</label>
                <label className="flex items-center gap-1.5"><input type="checkbox" checked={!!signing.allow_loopback} onChange={(e) => setOverview({ ...overview, signing: { ...signing, allow_loopback: e.target.checked } })} /> Allow Loopback / RFC1918 Endpoint</label>
              </div>
            </div>
          </VisualOrCodeEditor>
          <div className="flex flex-wrap gap-2">
            <button onClick={() => runWithStepUp(async () => { await apiFetch('/admin/signing', { method: 'PUT', body: JSON.stringify(overview.signing) }); setMsg('Signing API config saved.'); })} className="px-4 py-2 rounded-lg tb-btn-primary text-sm">Save Signing Config</button>
            <button onClick={() => runWithStepUp(async () => { setSignTestRes(await apiFetch('/admin/signing/test-connection', { method: 'POST', body: JSON.stringify(overview.signing) })); })} className="px-4 py-2 rounded-lg border border-sky-500/40 text-sm">Test Connection</button>
            <button onClick={() => runWithStepUp(async () => { setSignTestRes(await apiFetch('/admin/signing/test-sign', { method: 'POST', body: JSON.stringify(overview.signing) })); })} className="px-4 py-2 rounded-lg border border-emerald-500/40 text-sm">Test Live Sign</button>
          </div>
          {signTestRes && <pre className="text-xs p-3 rounded-lg bg-slate-900/70 text-slate-100 overflow-x-auto">{JSON.stringify(signTestRes, null, 2)}</pre>}
        </div>
      )}

      {tab === 'backups' && (
        <div className="tb-glass rounded-2xl p-6 space-y-6">
          <div className="flex flex-wrap justify-between items-center gap-3">
            <h3 className="font-semibold">AES-256-GCM Encrypted Backups, PostgreSQL pg_dump & Off-Box S3/SFTP Sync</h3>
            <button onClick={() => runWithStepUp(async () => { await apiFetch('/admin/backups', { method: 'POST' }); await loadAll(); setMsg('Encrypted backup created.'); })} className="px-4 py-2 rounded-lg tb-btn-primary text-sm">Create Backup Now</button>
          </div>

          <VisualOrCodeEditor
            title="Backup Schedule & Off-Box Replication"
            value={backupSchedule}
            onChange={(next) => setOverview({ ...overview, backup_schedule: next })}
          >
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap gap-4">
                <label className="flex items-center gap-1.5"><input type="checkbox" checked={!!backupSchedule.enabled} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, enabled: e.target.checked } })} /> Enable Scheduled Backups</label>
                <label className="flex items-center gap-1.5"><input type="checkbox" checked={backupSchedule.encrypt_archives !== false} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, encrypt_archives: e.target.checked } })} /> AES-256-GCM Archive Encryption</label>
                <label className="flex items-center gap-1.5"><input type="checkbox" checked={!!backupSchedule.offbox_enabled} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, offbox_enabled: e.target.checked } })} /> Enable Off-Box Sync</label>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block mb-1">Cron Expression (6-field sec min hr day mon dow)</label>
                  <input className="tb-input font-mono" value={backupSchedule.cron_expr || '0 0 3 * * *'} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, cron_expr: e.target.value } })} />
                </div>
                <div>
                  <label className="block mb-1">Retention Count</label>
                  <input type="number" className="tb-input" value={backupSchedule.retention_count || 14} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, retention_count: Number(e.target.value) } })} />
                </div>
                <div>
                  <label className="block mb-1">Off-Box Target Provider</label>
                  <select className="tb-input" value={backupSchedule.offbox_provider || 'none'} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, offbox_provider: e.target.value } })}>
                    <option value="none">None (Local Only)</option>
                    <option value="s3">S3 / Compatible Object Storage</option>
                    <option value="sftp">SFTP Server</option>
                  </select>
                </div>
              </div>
              {backupSchedule.offbox_provider === 's3' && (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-2">
                  <input className="tb-input" placeholder="S3 Endpoint (optional for AWS)" value={backupSchedule.s3_endpoint || ''} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, s3_endpoint: e.target.value } })} />
                  <input className="tb-input" placeholder="Region (us-east-1)" value={backupSchedule.s3_region || ''} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, s3_region: e.target.value } })} />
                  <input className="tb-input" placeholder="Bucket Name" value={backupSchedule.s3_bucket || ''} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, s3_bucket: e.target.value } })} />
                  <input className="tb-input" placeholder="Key Prefix" value={backupSchedule.s3_prefix || ''} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, s3_prefix: e.target.value } })} />
                  <input className="tb-input" placeholder="Access Key ID" value={backupSchedule.s3_access_key || ''} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, s3_access_key: e.target.value } })} />
                  <input className="tb-input" type="password" placeholder="Secret Access Key" value={backupSchedule.s3_secret_key || ''} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, s3_secret_key: e.target.value } })} />
                </div>
              )}
              {backupSchedule.offbox_provider === 'sftp' && (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-2">
                  <input className="tb-input" placeholder="SFTP Host" value={backupSchedule.sftp_host || ''} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, sftp_host: e.target.value } })} />
                  <input type="number" className="tb-input" placeholder="Port (22)" value={backupSchedule.sftp_port || 22} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, sftp_port: Number(e.target.value) } })} />
                  <input className="tb-input" placeholder="SSH User" value={backupSchedule.sftp_user || ''} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, sftp_user: e.target.value } })} />
                  <input className="tb-input sm:col-span-2" placeholder="Remote Directory (/backups/turnbuckle)" value={backupSchedule.sftp_remote_dir || ''} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, sftp_remote_dir: e.target.value } })} />
                  <input className="tb-input" placeholder="Private Key Path on Host" value={backupSchedule.sftp_key_path || ''} onChange={(e) => setOverview({ ...overview, backup_schedule: { ...backupSchedule, sftp_key_path: e.target.value } })} />
                </div>
              )}
            </div>
          </VisualOrCodeEditor>
          <div className="flex flex-wrap gap-3 items-center text-xs">
            <button
              onClick={() => runWithStepUp(async () => {
                await apiFetch('/admin/backups/schedule', { method: 'PUT', body: JSON.stringify(backupSchedule) });
                setMsg('Backup schedule & off-box sync configuration saved.');
              })}
              className="px-4 py-2 rounded-lg tb-btn-primary text-xs font-medium"
            >
              Save Schedule & Sync Config
            </button>
            <label className="px-3 py-2 rounded-lg border border-sky-500/40 cursor-pointer">
              Pre-Restore Inspect Archive
              <input
                type="file"
                className="hidden"
                onChange={async (e) => {
                  const input = e.currentTarget;
                  const file = input.files?.[0];
                  if (!file) return;
                  const fd = new FormData();
                  fd.append('file', file);
                  await runWithStepUp(async () => {
                    const manifest = await apiFetch('/admin/backups/inspect', { method: 'POST', body: fd });
                    setBackupInspectRes(manifest);
                  });
                  input.value = '';
                }}
              />
            </label>
            <label className="px-3 py-2 rounded-lg border border-amber-500/40 cursor-pointer text-amber-300">
              Restore from Backup File
              <input
                type="file"
                className="hidden"
                onChange={(e) => {
                  const input = e.currentTarget;
                  const file = input.files?.[0];
                  input.value = '';
                  if (!file) return;
                  setConfirmState({
                    open: true,
                    title: 'Restore Backup Archive',
                    description: `Restore "${file.name}" over the live database and configuration? This replaces current state and requires a service restart.`,
                    onConfirm: () => runWithStepUp(async () => {
                      const fd = new FormData();
                      fd.append('file', file);
                      await apiFetch('/admin/backups/restore', { method: 'POST', body: fd });
                      setMsg('Backup restored! Restart service to reload database state cleanly.');
                    })
                  });
                }}
              />
            </label>
          </div>
          {backupInspectRes && (
            <pre className="text-xs p-3 rounded-lg bg-slate-900/70 text-slate-100 overflow-x-auto">
              {JSON.stringify(backupInspectRes, null, 2)}
            </pre>
          )}
          {backups.map((b) => (
            <div key={b.id} className="p-3 rounded-xl border border-slate-500/20 flex flex-wrap items-center justify-between gap-2 text-xs">
              <span>{b.filename} ({Math.round(b.size_bytes / 1024)} KB) · {b.trigger_type}</span>
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={() => runWithStepUp(async () => {
                    const res = await apiFetch<any>(`/admin/backups/verify/${encodeURIComponent(b.filename)}`, { method: 'POST' });
                    const entries = res.manifest?.file_count ?? res.manifest?.files?.length ?? 0;
                    setMsg(`Verified ${b.filename}: OK=${res.ok ? 'yes' : 'no'}, DB=${res.db_engine || 'ok'} (header ${res.db_header_ok ? 'ok' : 'invalid'}), Entries=${entries}`);
                  })}
                  className="text-emerald-400 hover:underline"
                >
                  Verify Archive
                </button>
                <button
                  type="button"
                  onClick={() => runWithStepUp(async () => {
                    await apiFetch(`/admin/backups/sync-offbox/${encodeURIComponent(b.filename)}`, { method: 'POST' });
                    setMsg(`Synced ${b.filename} to off-box storage.`);
                  })}
                  className="text-indigo-400 hover:underline"
                >
                  Sync Off-Box
                </button>
                <button
                  type="button"
                  onClick={() => runWithStepUp(async () => {
                    const resp = await fetch(`/api/admin/backups/download/${encodeURIComponent(b.filename)}`, { credentials: 'include' });
                    if (!resp.ok) {
                      const txt = await resp.text();
                      throw new Error(txt || `Download failed (HTTP ${resp.status})`);
                    }
                    const blob = await resp.blob();
                    const objUrl = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = objUrl;
                    a.download = b.filename;
                    document.body.appendChild(a);
                    a.click();
                    a.remove();
                    URL.revokeObjectURL(objUrl);
                  })}
                  className="text-sky-400 hover:underline"
                >
                  Download
                </button>
              </div>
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
            <button onClick={() => runWithStepUp(async () => { await apiFetch('/admin/updates', { method: 'PUT', body: JSON.stringify(overview.updater) }); setMsg('Update preferences saved.'); })} className="px-3 py-2 rounded-lg border border-sky-500/40 text-xs">Save Update Policy</button>
            <button onClick={() => runWithStepUp(async () => { setUpdateCheckRes(await apiFetch('/admin/updates/check', { method: 'POST', body: JSON.stringify({ channel: overview.updater.channel }) })); })} className="px-4 py-2 rounded-lg tb-btn-primary text-xs font-medium">Check GitHub Updates</button>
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
                  onClick={() => runWithStepUp(async () => {
                    const r = await apiFetch<{ results: any[] }>('/admin/updates/sync', { method: 'POST', body: JSON.stringify({ os: osKey }) });
                    setSyncResults(r.results || []);
                    await loadAll();
                  })}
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
          <div className="pt-2 border-t border-slate-500/20 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold">Agent Binary Slots ({slots.length})</div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <select className="tb-input py-1" value={slotUploadOs} onChange={(e) => setSlotUploadOs(e.target.value)}>
                  <option value="windows">windows</option>
                  <option value="linux">linux</option>
                  <option value="macos">macos</option>
                </select>
                <select className="tb-input py-1" value={slotUploadArch} onChange={(e) => setSlotUploadArch(e.target.value)}>
                  <option value="amd64">amd64</option>
                  <option value="arm64">arm64</option>
                  <option value="universal">universal</option>
                </select>
                <input className="tb-input py-1 w-24" placeholder="Version" value={slotUploadVersion} onChange={(e) => setSlotUploadVersion(e.target.value)} />
                <select className="tb-input py-1" value={slotUploadChannel} onChange={(e) => setSlotUploadChannel(e.target.value)}>
                  <option value="stable">stable</option>
                  <option value="alpha">alpha</option>
                </select>
                <label className="px-3 py-1.5 rounded-lg border border-sky-500/40 cursor-pointer flex items-center gap-1 hover:bg-sky-500/10">
                  <Upload className="w-3.5 h-3.5" /> Upload Package
                  <input
                    type="file"
                    className="hidden"
                    onChange={async (e) => {
                      const input = e.currentTarget;
                      const f = input.files?.[0];
                      if (!f) return;
                      const fd = new FormData();
                      if (slotUploadVersion.trim()) fd.append('version', slotUploadVersion.trim());
                      fd.append('channel', slotUploadChannel);
                      fd.append('file', f);
                      await runWithStepUp(async () => {
                        await apiFetch(`/admin/agent-slots/${slotUploadOs}/${slotUploadArch}`, { method: 'POST', body: fd });
                        setMsg(`Uploaded custom package for ${slotUploadOs}/${slotUploadArch}.`);
                        await loadAll();
                      });
                      input.value = '';
                    }}
                  />
                </label>
              </div>
            </div>
            {slots.map((s) => (
              <div key={s.slot_key} className="p-2.5 rounded-lg border border-slate-500/20 flex items-center justify-between text-xs">
                <span>{s.os}/{s.arch} · v{s.version} {s.signed_pe ? '· Signed PE' : ''}</span>
                <button
                  type="button"
                  onClick={() => setConfirmState({
                    open: true,
                    title: 'Roll Back Agent Slot',
                    description: `Roll back ${s.os}/${s.arch} (currently v${s.version}) to its previous binary version?`,
                    onConfirm: () => runWithStepUp(async () => {
                      await apiFetch(`/admin/agent-slots/${s.os}/${s.arch}/rollback`, { method: 'POST' });
                      setMsg(`Rolled back ${s.os}/${s.arch}.`);
                      await loadAll();
                    })
                  })}
                  className="text-amber-400 hover:underline"
                >
                  Roll Back Previous
                </button>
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
              onClick={() => runWithStepUp(async () => {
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
                setOidcName('');
                setOidcIssuer('');
                setOidcClientId('');
                setOidcSecret('');
                setOidcScopes('openid profile email');
                setOidcGroupClaim('groups');
                setOidcAdminGroup('');
                setOidcTenantMapJson('{}');
                setOidcRequireVerifiedEmail(true);
                setMsg('OIDC provider saved.');
                await loadAll();
              })}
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
              <button
                type="button"
                onClick={() => setConfirmState({
                  open: true,
                  title: 'Delete OIDC Provider',
                  description: `Remove OIDC provider "${p.name}"? Users relying on it will not be able to sign in via SSO.`,
                  onConfirm: () => runWithStepUp(async () => {
                    await apiFetch(`/admin/oidc/${p.id}`, { method: 'DELETE' });
                    setMsg(`Deleted OIDC provider ${p.name}.`);
                    await loadAll();
                  })
                })}
                className="text-red-400"
              >
                Delete
              </button>
            </div>
          ))}

          <div className="pt-4 border-t border-slate-500/20 space-y-3">
            <h4 className="font-semibold text-sm">SCIM 2.0 Provisioning & De-Provisioning (<code>/scim/v2</code>)</h4>
            <div className="flex flex-wrap gap-2 items-center">
              <input className="tb-input max-w-xs" placeholder="Token Label (e.g. Directory SCIM)" value={scimTokName} onChange={(e) => setScimTokName(e.target.value)} />
              <button
                type="button"
                onClick={() => runWithStepUp(async () => {
                  const res = await apiFetch<{ plaintext_token: string }>('/admin/scim/tokens', { method: 'POST', body: JSON.stringify({ name: scimTokName }) });
                  setNewScimToken(res.plaintext_token);
                  setScimTokName('');
                  await loadAll();
                })}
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
                  <button
                    type="button"
                    onClick={() => setConfirmState({
                      open: true,
                      title: 'Revoke SCIM Token',
                      description: `Revoke SCIM bearer token "${t.name}"? Directory sync using this token will stop immediately.`,
                      onConfirm: () => runWithStepUp(async () => {
                        await apiFetch(`/admin/scim/tokens/${t.id}`, { method: 'DELETE' });
                        setMsg(`Revoked SCIM token ${t.name}.`);
                        await loadAll();
                      })
                    })}
                    className="text-red-400"
                  >
                    Revoke
                  </button>
                )}
              </div>
            ))}
          </div>

          {overview.security && (
            <div className="pt-4 border-t border-slate-500/20 space-y-4">
              <VisualOrCodeEditor
                title="System Security Hardening, Step-Up MFA & Enrollment"
                value={overview.security}
                onChange={(next) => setOverview({ ...overview, security: next })}
              >
                <div className="space-y-3 text-xs">
                  <div className="flex flex-wrap gap-4 items-center">
                    <label className="flex items-center gap-2">
                      <input type="checkbox" checked={!!overview.security.require_admin_step_up_mfa} onChange={(e) => setOverview({ ...overview, security: { ...overview.security, require_admin_step_up_mfa: e.target.checked } })} />
                      Require fresh Step-Up TOTP MFA for sensitive System Admin actions
                    </label>
                    <label className="flex items-center gap-2">
                      <input type="checkbox" checked={!!overview.security.allow_tokenless_enrollment} onChange={(e) => setOverview({ ...overview, security: { ...overview.security, allow_tokenless_enrollment: e.target.checked } })} />
                      Allow legacy tokenless endpoint enrollment (less strict)
                    </label>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block mb-1">Step-Up Verification Window (seconds)</label>
                      <input type="number" min={60} className="tb-input" value={overview.security.step_up_window_secs ?? 600} onChange={(e) => setOverview({ ...overview, security: { ...overview.security, step_up_window_secs: Number(e.target.value) } })} />
                    </div>
                    <div>
                      <label className="block mb-1">Prometheus <code>/metrics</code> Bearer Token (optional)</label>
                      <input className="tb-input" type="password" placeholder="Metrics bearer secret" value={overview.security.metrics_token || ''} onChange={(e) => setOverview({ ...overview, security: { ...overview.security, metrics_token: e.target.value } })} />
                    </div>
                  </div>
                </div>
              </VisualOrCodeEditor>
              <button
                type="button"
                onClick={() => runWithStepUp(async () => {
                  await apiFetch('/admin/security', { method: 'PUT', body: JSON.stringify(overview.security) });
                  setMsg('Security policy updated.');
                  await loadAll();
                })}
                className="px-3 py-2 rounded-lg tb-btn-primary text-xs"
              >
                Save Security Policy
              </button>
            </div>
          )}

          {overview.ha_cluster && (
            <div className="pt-4 border-t border-slate-500/20 space-y-2 text-xs">
              <h4 className="font-semibold text-sm flex items-center gap-1.5"><Server className="w-4 h-4 text-sky-400" /> Multi-Node HA Control-Plane Bus</h4>
              <div className="p-3 rounded-xl border border-slate-500/20 flex flex-wrap gap-6">
                <span>Mode: <strong className="font-mono">{overview.ha_cluster.mode}</strong></span>
                <span>Node ID: <strong className="font-mono">{overview.ha_cluster.node_id}</strong></span>
                <span>HA Active: <strong>{overview.ha_cluster.active ? 'Yes' : 'No'}</strong></span>
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'audit' && auditResp && (() => {
        const filteredLogs = (auditResp.logs || []).filter((a: any) => {
          const q = auditSearch.trim().toLowerCase();
          if (auditActionFilter && a.action !== auditActionFilter) return false;
          if (!q) return true;
          return `${a.action} ${a.actor_email || ''} ${a.target_type} ${a.target_id || ''} ${JSON.stringify(a.detail || {})}`.toLowerCase().includes(q);
        });
        const uniqueActions = Array.from(new Set((auditResp.logs || []).map((a: any) => String(a.action))));
        const pageSize = 25;
        const totalPages = Math.max(1, Math.ceil(filteredLogs.length / pageSize));
        const curPage = Math.min(auditPage, totalPages);
        const pageLogs = filteredLogs.slice((curPage - 1) * pageSize, curPage * pageSize);

        const exportLogs = (fmt: 'json' | 'csv') => {
          const content = fmt === 'json'
            ? JSON.stringify(filteredLogs, null, 2)
            : ['seq,created_at,action,actor_email,target_type,target_id', ...filteredLogs.map((a: any) => [csvCell(a.seq), csvCell(a.created_at), csvCell(a.action), csvCell(a.actor_email || 'system'), csvCell(a.target_type), csvCell(a.target_id || '')].join(','))].join('\n');
          const blob = new Blob([content], { type: fmt === 'json' ? 'application/json' : 'text/csv' });
          const url = URL.createObjectURL(blob);
          const link = document.createElement('a');
          link.href = url;
          link.download = `turnbuckle-global-audit.${fmt}`;
          link.click();
          URL.revokeObjectURL(url);
        };

        return (
          <div className="space-y-6">
            <div className="tb-glass rounded-2xl p-6 space-y-4">
              <VisualOrCodeEditor
                title="SIEM Webhook & Alert Notifications"
                description="Real-time JSON, CEF, Slack, Teams, or Discord webhook streaming and SMTP alerts."
                value={siem}
                onChange={(next) => setOverview({ ...overview, siem: next })}
              >
                <div className="space-y-3 text-xs">
                  <div className="flex flex-wrap gap-4">
                    <label className="flex items-center gap-1.5"><input type="checkbox" checked={!!siem.webhook_enabled} onChange={(e) => setOverview({ ...overview, siem: { ...siem, webhook_enabled: e.target.checked } })} /> Enable SIEM Webhook</label>
                    <label className="flex items-center gap-1.5"><input type="checkbox" checked={!!siem.smtp_alerts_enabled} onChange={(e) => setOverview({ ...overview, siem: { ...siem, smtp_alerts_enabled: e.target.checked } })} /> Enable SMTP Security Alerts</label>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <input className="tb-input sm:col-span-2" placeholder="https://siem.yourdomain.com/ingest" value={siem.webhook_url || ''} onChange={(e) => setOverview({ ...overview, siem: { ...siem, webhook_url: e.target.value } })} />
                    <select className="tb-input" value={siem.webhook_format || 'json'} onChange={(e) => setOverview({ ...overview, siem: { ...siem, webhook_format: e.target.value } })}>
                      <option value="json">JSON</option>
                      <option value="cef">ArcSight CEF</option>
                      <option value="slack">Slack</option>
                      <option value="teams">Microsoft Teams</option>
                      <option value="discord">Discord</option>
                    </select>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <input className="tb-input" type="password" placeholder="HMAC Webhook Secret" value={siem.webhook_secret || ''} onChange={(e) => setOverview({ ...overview, siem: { ...siem, webhook_secret: e.target.value } })} />
                    <input className="tb-input" placeholder="SMTP Alert Recipients (comma-separated)" value={(siem.smtp_alert_recipients || []).join(', ')} onChange={(e) => setOverview({ ...overview, siem: { ...siem, smtp_alert_recipients: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) } })} />
                  </div>
                  <div>
                    <label className="block mb-1">Subscribed Event Types (comma-separated, e.g. auth.login_failed, bridge.created, jit.requested)</label>
                    <input className="tb-input font-mono" value={(siem.alert_events || []).join(', ')} onChange={(e) => setOverview({ ...overview, siem: { ...siem, alert_events: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) } })} />
                  </div>
                </div>
              </VisualOrCodeEditor>
              <button
                type="button"
                onClick={() => runWithStepUp(async () => {
                  await apiFetch('/admin/siem', { method: 'PUT', body: JSON.stringify(siem) });
                  setMsg('SIEM & alert rules saved.');
                })}
                className="px-4 py-2 rounded-lg tb-btn-primary text-xs font-medium"
              >
                Save SIEM Configuration
              </button>
            </div>

            <div className="tb-glass rounded-2xl p-6 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-semibold">Global Cryptographic Audit Log</h3>
                <div className="flex flex-wrap items-center gap-2">
                  <button type="button" onClick={() => exportLogs('csv')} className="px-2.5 py-1 rounded border border-slate-500/30 text-xs flex items-center gap-1"><Download className="w-3 h-3" /> CSV</button>
                  <button type="button" onClick={() => exportLogs('json')} className="px-2.5 py-1 rounded border border-slate-500/30 text-xs flex items-center gap-1"><Download className="w-3 h-3" /> JSON</button>
                  <span className={`px-3 py-1 rounded-full text-xs font-medium ${auditResp.chain_valid ? 'bg-emerald-500/20 text-emerald-400' : 'bg-red-500/20 text-red-400'}`}>
                    HMAC-SHA256 Chain: {auditResp.chain_valid ? `VALID (${auditResp.verified_count} entries)` : 'BROKEN'}
                  </span>
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <input className="tb-input sm:col-span-2 text-xs" placeholder="Search actor, action, target, details..." value={auditSearch} onChange={(e) => { setAuditSearch(e.target.value); setAuditPage(1); }} />
                <select className="tb-input text-xs" value={auditActionFilter} onChange={(e) => { setAuditActionFilter(e.target.value); setAuditPage(1); }}>
                  <option value="">All Actions ({uniqueActions.length})</option>
                  {uniqueActions.map((act) => <option key={act} value={act}>{act}</option>)}
                </select>
              </div>
              {pageLogs.map((a: any) => (
                <div key={a.id} className="p-2.5 rounded-lg border border-slate-500/20 flex flex-wrap justify-between text-xs">
                  <span><strong>{a.action}</strong> · {a.actor_email || 'system'} · {a.target_type} ({a.target_id || '-'})</span>
                  <span className="font-mono opacity-65">#{a.seq} · {a.created_at}</span>
                </div>
              ))}
              {totalPages > 1 && (
                <div className="flex items-center justify-between text-xs pt-2">
                  <span>Showing page {curPage} of {totalPages} ({filteredLogs.length} entries)</span>
                  <div className="flex gap-2">
                    <button type="button" disabled={curPage <= 1} onClick={() => setAuditPage(curPage - 1)} className="px-2.5 py-1 rounded border border-slate-500/30 disabled:opacity-40">Prev</button>
                    <button type="button" disabled={curPage >= totalPages} onClick={() => setAuditPage(curPage + 1)} className="px-2.5 py-1 rounded border border-slate-500/30 disabled:opacity-40">Next</button>
                  </div>
                </div>
              )}
            </div>
          </div>
        );
      })()}

      {tab === 'ipc' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <VisualOrCodeEditor
            title="Local IPC v1 Connector (Read-Only, Opt-In)"
            description="Expose live tunnel state, transport quality, RTT, metered status, and route reachability to local software such as SyncCrest. Disabled by default — when disabled, the pipe/socket is never created."
            value={localIpc}
            onChange={(next) => setOverview({ ...overview, ipc: next })}
          >
            <div className="space-y-4">
              <label className="flex items-center gap-2.5 text-sm font-medium p-3 rounded-xl border border-slate-500/20">
                <input
                  type="checkbox"
                  checked={localIpc.enabled}
                  onChange={(e) => setOverview({ ...overview, ipc: { ...localIpc, enabled: e.target.checked } })}
                />
                <span>Enable Local IPC v1 Endpoint on Endpoints</span>
                <span className={`ml-auto px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                  localIpc.enabled
                    ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                    : 'bg-slate-500/15 text-slate-600 dark:text-slate-400'
                }`}>
                  {localIpc.enabled ? 'ENABLED' : 'DISABLED (ABSENT)'}
                </span>
              </label>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="block mb-1 opacity-75">Windows Named Pipe</label>
                  <input
                    className="tb-input font-mono"
                    value={localIpc.pipe_name}
                    onChange={(e) => setOverview({ ...overview, ipc: { ...localIpc, pipe_name: e.target.value } })}
                    placeholder="\\.\pipe\TurnBuckle\v1\ipc"
                  />
                </div>
                <div>
                  <label className="block mb-1 opacity-75">Linux / macOS Unix Socket</label>
                  <input
                    className="tb-input font-mono"
                    value={localIpc.socket_path}
                    onChange={(e) => setOverview({ ...overview, ipc: { ...localIpc, socket_path: e.target.value } })}
                    placeholder="/run/turnbuckle/v1/ipc.sock"
                  />
                </div>
                <div>
                  <label className="block mb-1 opacity-75">Windows Allowed Groups (comma-separated)</label>
                  <input
                    className="tb-input"
                    value={(localIpc.allowed_groups || []).join(', ')}
                    onChange={(e) => setOverview({
                      ...overview,
                      ipc: {
                        ...localIpc,
                        allowed_groups: e.target.value.split(',').map((s) => s.trim()).filter(Boolean)
                      }
                    })}
                    placeholder="Authenticated Users"
                  />
                </div>
                <div>
                  <label className="block mb-1 opacity-75">Unix Socket Group (mode 0660)</label>
                  <input
                    className="tb-input font-mono"
                    value={localIpc.unix_group}
                    onChange={(e) => setOverview({ ...overview, ipc: { ...localIpc, unix_group: e.target.value } })}
                    placeholder="turnbuckle"
                  />
                </div>
                <div>
                  <label className="block mb-1 opacity-75">Max Concurrent Clients</label>
                  <input
                    type="number"
                    min={1}
                    max={256}
                    className="tb-input"
                    value={localIpc.max_clients}
                    onChange={(e) => setOverview({ ...overview, ipc: { ...localIpc, max_clients: Number(e.target.value) || 32 } })}
                  />
                </div>
                <label className="flex items-center gap-2 pt-5">
                  <input
                    type="checkbox"
                    checked={localIpc.allow_check_target}
                    onChange={(e) => setOverview({ ...overview, ipc: { ...localIpc, allow_check_target: e.target.checked } })}
                  />
                  Allow <code>check_target</code> reachability probes
                </label>
              </div>

              <div className="p-3 rounded-xl bg-sky-500/10 border border-sky-500/25 text-xs space-y-1">
                <div className="font-semibold text-sky-700 dark:text-sky-300">Security Guarantees (Protocol v1)</div>
                <ul className="list-disc list-inside opacity-80 space-y-0.5">
                  <li>Strictly read-only: no command can connect, disconnect, alter routes, or export keys.</li>
                  <li>Minimal disclosure: only exposes state, profile name, tenant ID, transport mode (<code>direct</code>/<code>relay</code>), RTT, metered hint, tunnel IP, and CIDR routes.</li>
                  <li>Bounded UTF-8 NDJSON framing (256 KiB hard line limit) with OS-enforced ACLs/DACLs and <code>PIPE_REJECT_REMOTE_CLIENTS</code>.</li>
                  <li>Changes push live to connected endpoints over <code>/ws/agent</code>; disabling emits <code>disconnected</code> and removes the endpoint.</li>
                </ul>
              </div>
            </div>
          </VisualOrCodeEditor>

          <button
            type="button"
            onClick={() => runWithStepUp(async () => {
              const updated = await apiFetch<LocalIpcConfig>('/admin/local-ipc', {
                method: 'PUT',
                body: JSON.stringify(localIpc)
              });
              setOverview({ ...overview, ipc: updated });
              setMsg(`Local IPC v1 configuration saved (${updated.enabled ? 'enabled' : 'disabled'}) and pushed to online endpoints.`);
            })}
            className="px-5 py-2 rounded-lg tb-btn-primary text-xs font-semibold"
          >
            Save &amp; Push Local IPC Config
          </button>
        </div>
      )}

      {stepUpModal}
      <ConfirmDialog
        open={confirmState.open}
        title={confirmState.title}
        description={confirmState.description}
        onCancel={() => setConfirmState((s) => ({ ...s, open: false }))}
        onConfirm={() => {
          const fn = confirmState.onConfirm;
          setConfirmState((s) => ({ ...s, open: false }));
          fn();
        }}
      />
    </div>
  );
};
