import React, { useEffect, useState } from 'react';
import { Laptop, QrCode, Fingerprint, Shield, KeyRound, Trash2, Clock, Copy, Check, Link2 } from 'lucide-react';
import { apiFetch, runPasskeyRegister } from '../api';
import type { DeviceRecord, TenantMembership, UserRecord } from '../types';
import { ModalDialog } from '../components/ModalDialog';
import { ConfirmDialog } from '../components/ConfirmDialog';

interface Props {
  user: UserRecord;
  memberships: TenantMembership[];
  passkeys: { id: string; label: string; created_at: string; last_used_at: string | null }[];
  onRefreshMe: () => void;
}

const DEVICE_STATE_LABELS: Record<string, string> = {
  active: 'Active',
  floating_unassigned: 'Awaiting Sign-In',
  paused_reauth: 'Sign-In Required',
  pending_approval: 'Pending Approval',
  paused_posture: 'Compliance Check Required',
  revoked: 'Revoked'
};

export const SelfServicePage: React.FC<Props> = ({ user, memberships, passkeys, onRefreshMe }) => {
  const [devices, setDevices] = useState<{ device: DeviceRecord; online: boolean }[]>([]);
  const [selectedTenant, setSelectedTenant] = useState(memberships[0]?.tenant_id || '');
  const [wgName, setWgName] = useState('');
  const [wgFullTunnel, setWgFullTunnel] = useState(false);
  const [wgOutput, setWgOutput] = useState<{ config_text: string; qr_svg: string } | null>(null);
  const [staticConfigs, setStaticConfigs] = useState<any[]>([]);

  const [resources, setResources] = useState<{ id: string; name: string; fqdn_pattern: string }[]>([]);
  const [jitResource, setJitResource] = useState('');
  const [jitDevice, setJitDevice] = useState('');
  const [jitDuration, setJitDuration] = useState(60);
  const [jitReason, setJitReason] = useState('');

  const [passkeyLabel, setPasskeyLabel] = useState('');
  const [totpSetup, setTotpSetup] = useState<{ secret: string; qr_svg: string; recovery_codes: string[] } | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [disableTotpOpen, setDisableTotpOpen] = useState(false);
  const [disableTotpCode, setDisableTotpCode] = useState('');
  const [adoptionToken, setAdoptionToken] = useState<{ adoption_token: string; tenant_id: string; expires_at: string } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [sessions, setSessions] = useState<any[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [confirmState, setConfirmState] = useState<{ open: boolean; title: string; description: string; onConfirm: () => void }>({
    open: false,
    title: '',
    description: '',
    onConfirm: () => {}
  });

  const copyText = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).then(() => {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    }).catch(() => {});
  };

  const tenantDevices = selectedTenant ? devices.filter((d) => d.device.tenant_id === selectedTenant) : devices;

  async function loadAll() {
    const [devs, sess] = await Promise.all([
      apiFetch<{ device: DeviceRecord; online: boolean }[]>('/self/devices').catch(() => []),
      apiFetch<any[]>('/self/sessions').catch(() => [])
    ]);
    setDevices(devs);
    setSessions(sess);
    const filteredDevs = selectedTenant ? devs.filter((d) => d.device.tenant_id === selectedTenant) : devs;
    setJitDevice((prev) => (filteredDevs.some((d) => d.device.id === prev) ? prev : filteredDevs[0]?.device.id || ''));
    if (selectedTenant) {
      const [cfgs, res] = await Promise.all([
        apiFetch<any[]>(`/self/wg-configs/${selectedTenant}`).catch(() => []),
        apiFetch<any[]>(`/tenants/${selectedTenant}/resources`).catch(() => [])
      ]);
      setStaticConfigs(cfgs);
      setResources(res);
      setJitResource((prev) => (res.some((r: any) => r.id === prev) ? prev : res[0]?.id || ''));
    } else {
      setStaticConfigs([]);
      setResources([]);
      setJitResource('');
    }
  }

  useEffect(() => {
    loadAll();
  }, [selectedTenant]);

  async function generateWgConfig(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    try {
      const res = await apiFetch<{ config_text: string; qr_svg: string }>('/self/wg-configs', {
        method: 'POST',
        body: JSON.stringify({
          tenant_id: selectedTenant,
          name: wgName,
          full_tunnel: wgFullTunnel,
          expires_days: 90
        })
      });
      setWgOutput(res);
      loadAll();
    } catch (e: any) {
      setErr(e.message);
    }
  }

  async function submitJit(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    try {
      await apiFetch('/self/jit', {
        method: 'POST',
        body: JSON.stringify({
          tenant_id: selectedTenant,
          device_id: jitDevice,
          resource_id: jitResource,
          duration_minutes: jitDuration,
          reason: jitReason
        })
      });
      setMsg('JIT temporary access request submitted for admin approval.');
      setJitReason('');
    } catch (e: any) {
      setErr(e.message);
    }
  }

  async function enrollPasskey() {
    setErr(null);
    try {
      await runPasskeyRegister(passkeyLabel.trim() || 'Security Key');
      setPasskeyLabel('');
      setMsg('Passkey / Hardware Key registered!');
      onRefreshMe();
    } catch (e: any) {
      setErr(e.message);
    }
  }

  async function startTotp() {
    setErr(null);
    try {
      const res = await apiFetch<typeof totpSetup>('/auth/totp/begin', { method: 'POST' });
      setTotpSetup(res);
    } catch (e: any) {
      setErr(e?.message || 'Failed to start TOTP enrollment.');
    }
  }

  async function confirmTotp() {
    setErr(null);
    try {
      await apiFetch('/auth/totp/confirm', { method: 'POST', body: JSON.stringify({ code: totpCode }) });
      setTotpSetup(null);
      setTotpCode('');
      setMsg('TOTP 2FA enabled!');
      onRefreshMe();
    } catch (e: any) {
      setErr(e?.message || 'Invalid verification code.');
    }
  }

  async function confirmDisableTotp(e: React.FormEvent) {
    e.preventDefault();
    if (!disableTotpCode.trim()) return;
    setErr(null);
    try {
      await apiFetch('/auth/totp/disable', { method: 'POST', body: JSON.stringify({ code: disableTotpCode.trim() }) });
      setDisableTotpOpen(false);
      setDisableTotpCode('');
      setMsg('TOTP 2FA disabled.');
      onRefreshMe();
    } catch (e: any) {
      setErr(e.message);
    }
  }

  async function generateAdoptionToken() {
    setErr(null);
    try {
      const res = await apiFetch<{ adoption_token: string; tenant_id: string; expires_at: string }>(
        '/self/adoption-token',
        {
          method: 'POST',
          body: JSON.stringify({ tenant_id: selectedTenant || undefined })
        }
      );
      setAdoptionToken(res);
      setMsg('Endpoint adoption token generated.');
    } catch (e: any) {
      setErr(e.message);
    }
  }

  return (
    <div className="space-y-6">
      {msg && <div className="p-3 rounded-xl bg-emerald-500/15 border border-emerald-500/35 text-emerald-400 text-sm">{msg}</div>}
      {err && <div className="p-3 rounded-xl bg-red-500/15 border border-red-500/35 text-red-400 text-sm">{err}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="tb-glass rounded-2xl p-6">
          <h2 className="text-lg font-semibold flex items-center gap-2 mb-4"><Laptop className="w-5 h-5 text-sky-400" /> My Devices</h2>
          {devices.length === 0 ? (
            <p className="text-sm opacity-70">No devices signed in under your account yet. Download and sign in with the client app to connect.</p>
          ) : (
            <div className="space-y-3">
              {devices.map(({ device, online }) => (
                <div key={device.id} className="p-3.5 rounded-xl border border-slate-500/20 flex items-center justify-between">
                  <div>
                    <div className="font-medium flex items-center gap-2">
                      <span className={`w-2.5 h-2.5 rounded-full ${online ? 'bg-emerald-400' : 'bg-slate-400'}`} />
                      {device.name}
                      <span className="text-[11px] px-2 py-0.5 rounded bg-sky-500/15 text-sky-400">{DEVICE_STATE_LABELS[device.state] || device.state}</span>
                    </div>
                    <div className="text-xs opacity-70 mt-1 font-mono">
                      {device.overlay_ip} · {device.os}/{device.arch} · v{device.agent_version}
                      {device.transport_mode ? ` · ${device.transport_mode.toUpperCase()}` : ''}
                      {typeof device.last_handshake_age_secs === 'number' ? ` · ${device.last_handshake_age_secs}s ago` : ''}
                      {(device.last_rx_bytes || device.last_tx_bytes) ? ` · ↓${Math.round((device.last_rx_bytes || 0) / 1024)}KB ↑${Math.round((device.last_tx_bytes || 0) / 1024)}KB` : ''}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-lg font-semibold flex items-center gap-2"><QrCode className="w-5 h-5 text-sky-400" /> Manual WireGuard Setup</h2>
            {memberships.length > 0 && (
              <select className="tb-input max-w-[180px]" value={selectedTenant} onChange={(e) => setSelectedTenant(e.target.value)}>
                {memberships.map((m) => <option key={m.tenant_id} value={m.tenant_id}>{m.tenant_name}</option>)}
              </select>
            )}
          </div>
          <form onSubmit={generateWgConfig} className="space-y-3">
            <input className="tb-input" required value={wgName} onChange={(e) => setWgName(e.target.value)} placeholder="Device or profile name" />
            <label className="flex items-center gap-2 text-xs">
              <input type="checkbox" checked={wgFullTunnel} onChange={(e) => setWgFullTunnel(e.target.checked)} />
              Route all internet traffic through VPN (Full Tunnel)
            </label>
            <button type="submit" className="px-4 py-2 rounded-lg tb-btn-primary text-sm font-medium">Generate WireGuard Profile</button>
          </form>
          {wgOutput && (
            <div className="p-4 rounded-xl border border-slate-500/20 space-y-3">
              <div className="flex items-start justify-between gap-2">
                <img
                  src={`data:image/svg+xml;utf8,${encodeURIComponent(wgOutput.qr_svg)}`}
                  alt="WireGuard configuration QR code"
                  className="bg-white p-3 rounded-lg inline-block w-40 h-40"
                />
                <button
                  type="button"
                  onClick={() => copyText('wg', wgOutput.config_text)}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-500/30 text-xs flex items-center gap-1.5 hover:bg-slate-500/10"
                >
                  {copiedKey === 'wg' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedKey === 'wg' ? 'Copied' : 'Copy Config'}
                </button>
              </div>
              <pre className="text-xs font-mono p-3 rounded-lg bg-slate-900/80 text-slate-100 overflow-x-auto">{wgOutput.config_text}</pre>
            </div>
          )}
          {staticConfigs.length > 0 && (
            <div className="space-y-1.5 pt-2 border-t border-slate-500/20">
              <div className="text-xs font-medium opacity-75">Issued Static Profiles</div>
              {staticConfigs.map((c) => (
                <div key={c.id} className="flex items-center justify-between text-xs py-1">
                  <span>{c.name} ({c.overlay_ip}) {c.revoked_at ? '· REVOKED' : ''}</span>
                  {!c.revoked_at && (
                    <button
                      type="button"
                      onClick={() => setConfirmState({
                        open: true,
                        title: 'Revoke WireGuard Profile',
                        description: `Revoke static WireGuard profile "${c.name}" (${c.overlay_ip})?`,
                        onConfirm: async () => {
                          setErr(null);
                          try {
                            await apiFetch(`/self/wg-configs/${selectedTenant}/${c.id}`, { method: 'DELETE' });
                            setMsg(`Revoked profile ${c.name}.`);
                            await loadAll();
                          } catch (e: any) {
                            setErr(e?.message || 'Failed to revoke WireGuard profile.');
                          }
                        }
                      })}
                      className="text-red-400 hover:underline"
                    >
                      Revoke
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h2 className="text-lg font-semibold flex items-center gap-2"><Shield className="w-5 h-5 text-sky-400" /> Two-Factor Authentication</h2>
          <div className="flex gap-2">
            <input className="tb-input" value={passkeyLabel} onChange={(e) => setPasskeyLabel(e.target.value)} placeholder="Security key or device label" />
            <button onClick={enrollPasskey} className="px-4 py-2 rounded-lg tb-btn-primary text-sm font-medium whitespace-nowrap flex items-center gap-1.5">
              <Fingerprint className="w-4 h-4" /> Register Key
            </button>
          </div>
          {passkeys.map((pk) => (
            <div key={pk.id} className="flex items-center justify-between text-sm p-2.5 rounded-lg border border-slate-500/20">
              <span>{pk.label}</span>
              <button
                type="button"
                aria-label={`Delete passkey ${pk.label}`}
                onClick={() => setConfirmState({
                  open: true,
                  title: 'Delete Passkey',
                  description: `Remove passkey / security key "${pk.label}" from your account?`,
                  onConfirm: async () => {
                    setErr(null);
                    try {
                      await apiFetch(`/self/passkeys/${pk.id}`, { method: 'DELETE' });
                      setMsg(`Removed passkey ${pk.label}.`);
                      onRefreshMe();
                    } catch (e: any) {
                      setErr(e?.message || 'Failed to delete passkey.');
                    }
                  }
                })}
                className="text-red-600 dark:text-red-400"
              >
                <Trash2 className="w-4 h-4" />
              </button>
            </div>
          ))}
          <div className="pt-3 border-t border-slate-500/20">
            {user.totp_enabled ? (
              <div className="flex items-center justify-between">
                <span className="text-sm text-emerald-400 flex items-center gap-1.5"><KeyRound className="w-4 h-4" /> TOTP Authenticator Enabled</span>
                <button type="button" onClick={() => setDisableTotpOpen(true)} className="text-xs text-red-400 hover:underline">Disable TOTP</button>
              </div>
            ) : (
              <div className="space-y-3">
                <button onClick={startTotp} className="px-4 py-2 rounded-lg border border-sky-500/40 text-sm">Enable TOTP Authenticator</button>
                {totpSetup && (
                  <div className="p-4 rounded-xl border border-slate-500/20 space-y-3">
                    <img
                      src={`data:image/svg+xml;utf8,${encodeURIComponent(totpSetup.qr_svg)}`}
                      alt="TOTP authenticator QR code"
                      className="bg-white p-2 rounded inline-block w-36 h-36"
                    />
                    <div className="text-xs font-mono">Secret: {totpSetup.secret}</div>
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span>Recovery Codes: <span className="font-mono">{totpSetup.recovery_codes.join(', ')}</span></span>
                      <button
                        type="button"
                        onClick={() => copyText('recovery', totpSetup.recovery_codes.join('\n'))}
                        className="px-2 py-1 rounded border border-slate-500/30 text-[11px] flex items-center gap-1 shrink-0"
                      >
                        {copiedKey === 'recovery' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                        {copiedKey === 'recovery' ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                    <div className="flex gap-2">
                      <input className="tb-input" value={totpCode} onChange={(e) => setTotpCode(e.target.value)} placeholder="Enter 6-digit code" />
                      <button onClick={confirmTotp} className="px-4 py-2 rounded-lg tb-btn-primary text-sm">Verify</button>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h2 className="text-lg font-semibold flex items-center gap-2"><Clock className="w-5 h-5 text-sky-400" /> Temporary Access & Active Sessions</h2>
          {resources.length > 0 && tenantDevices.length > 0 ? (
            <form onSubmit={submitJit} className="space-y-3">
              <div className="grid grid-cols-2 gap-2">
                <select className="tb-input" value={jitDevice} onChange={(e) => setJitDevice(e.target.value)}>
                  {tenantDevices.map((d) => <option key={d.device.id} value={d.device.id}>{d.device.name}</option>)}
                </select>
                <select className="tb-input" value={jitResource} onChange={(e) => setJitResource(e.target.value)}>
                  {resources.map((r) => <option key={r.id} value={r.id}>{r.name} ({r.fqdn_pattern})</option>)}
                </select>
              </div>
              <div className="grid grid-cols-3 gap-2">
                <input type="number" className="tb-input" value={jitDuration} onChange={(e) => setJitDuration(Number(e.target.value))} min={5} max={1440} />
                <input className="tb-input col-span-2" required value={jitReason} onChange={(e) => setJitReason(e.target.value)} placeholder="Ticket / Business reason" />
              </div>
              <button type="submit" className="px-4 py-2 rounded-lg tb-btn-primary text-sm font-medium">Request Temporary Access</button>
            </form>
          ) : (
            <p className="text-xs opacity-70">No private app resources or active devices are available for temporary access in this workspace.</p>
          )}
          <div className="pt-3 border-t border-slate-500/20 space-y-2">
            <div className="text-xs font-semibold opacity-75">Active Web Sessions</div>
            {sessions.map((s) => (
              <div key={s.id} className="flex items-center justify-between text-xs p-2 rounded-lg border border-slate-500/20">
                <span className="truncate max-w-[260px]">{s.ip} · {s.user_agent}</span>
                <button
                  type="button"
                  onClick={() => setConfirmState({
                    open: true,
                    title: 'Revoke Web Session',
                    description: `Sign out web session from ${s.ip}?`,
                    onConfirm: async () => {
                      setErr(null);
                      try {
                        await apiFetch(`/self/sessions/${s.id}`, { method: 'DELETE' });
                        setMsg('Web session revoked.');
                        await loadAll();
                      } catch (e: any) {
                        setErr(e?.message || 'Failed to revoke session.');
                      }
                    }
                  })}
                  className="text-red-400 hover:underline"
                >
                  Revoke
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="tb-glass rounded-2xl p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold flex items-center gap-2"><Link2 className="w-5 h-5 text-sky-400" /> Endpoint Adoption Token</h2>
            <p className="text-xs opacity-70 mt-0.5">Generate a short-lived signed token to enroll a new workstation or headless node directly into your workspace.</p>
          </div>
          <div className="flex items-center gap-2">
            {memberships.length > 0 && (
              <select className="tb-input max-w-[180px]" value={selectedTenant} onChange={(e) => setSelectedTenant(e.target.value)}>
                {memberships.map((m) => <option key={m.tenant_id} value={m.tenant_id}>{m.tenant_name}</option>)}
              </select>
            )}
            <button type="button" onClick={generateAdoptionToken} className="px-4 py-2 rounded-lg tb-btn-primary text-xs font-medium whitespace-nowrap">
              Generate Adoption Token
            </button>
          </div>
        </div>
        {adoptionToken && (
          <div className="p-4 rounded-xl border border-slate-500/20 space-y-2 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono break-all text-emerald-400">{adoptionToken.adoption_token}</span>
              <button
                type="button"
                onClick={() => copyText('adopt', adoptionToken.adoption_token)}
                className="px-2.5 py-1 rounded border border-slate-500/30 flex items-center gap-1"
              >
                {copiedKey === 'adopt' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copiedKey === 'adopt' ? 'Copied' : 'Copy Token'}
              </button>
            </div>
            <div className="opacity-70">Expires at: {new Date(adoptionToken.expires_at).toLocaleString()}</div>
            <pre className="p-2.5 rounded-lg bg-slate-900/80 text-slate-100 font-mono overflow-x-auto">turnbuckle-agent enroll --adoption-token {adoptionToken.adoption_token}</pre>
          </div>
        )}
      </div>

      <ModalDialog
        open={disableTotpOpen}
        title="Disable Two-Factor Authentication"
        description="Enter a current 6-digit code from your authenticator app to confirm."
        onClose={() => { setDisableTotpOpen(false); setDisableTotpCode(''); }}
      >
        <form onSubmit={confirmDisableTotp} className="space-y-3">
          <input
            autoFocus
            className="tb-input font-mono tracking-widest text-center"
            value={disableTotpCode}
            onChange={(e) => setDisableTotpCode(e.target.value)}
            placeholder="000000"
            maxLength={10}
            required
          />
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setDisableTotpOpen(false)} className="px-3 py-1.5 rounded-lg border border-slate-500/30 text-xs">
              Cancel
            </button>
            <button type="submit" className="px-4 py-1.5 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-medium">
              Disable TOTP
            </button>
          </div>
        </form>
      </ModalDialog>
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
