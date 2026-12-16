import React, { useEffect, useState } from 'react';
import { Laptop, QrCode, Fingerprint, Shield, KeyRound, Trash2, Clock } from 'lucide-react';
import { apiFetch, runPasskeyRegister } from '../api';
import type { DeviceRecord, TenantMembership, UserRecord } from '../types';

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
  const [sessions, setSessions] = useState<any[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function loadAll() {
    const [devs, sess] = await Promise.all([
      apiFetch<{ device: DeviceRecord; online: boolean }[]>('/self/devices').catch(() => []),
      apiFetch<any[]>('/self/sessions').catch(() => [])
    ]);
    setDevices(devs);
    setSessions(sess);
    if (devs[0] && !jitDevice) setJitDevice(devs[0].device.id);
    if (selectedTenant) {
      const [cfgs, res] = await Promise.all([
        apiFetch<any[]>(`/self/wg-configs/${selectedTenant}`).catch(() => []),
        apiFetch<any[]>(`/tenants/${selectedTenant}/resources`).catch(() => [])
      ]);
      setStaticConfigs(cfgs);
      setResources(res);
      if (res[0] && !jitResource) setJitResource(res[0].id);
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
    const res = await apiFetch<typeof totpSetup>('/auth/totp/begin', { method: 'POST' });
    setTotpSetup(res);
  }

  async function confirmTotp() {
    await apiFetch('/auth/totp/confirm', { method: 'POST', body: JSON.stringify({ code: totpCode }) });
    setTotpSetup(null);
    setTotpCode('');
    setMsg('TOTP 2FA enabled!');
    onRefreshMe();
  }

  async function disableTotp() {
    const code = prompt('Enter current 6-digit TOTP code to disable 2FA:') || '';
    if (!code) return;
    await apiFetch('/auth/totp/disable', { method: 'POST', body: JSON.stringify({ code }) });
    setMsg('TOTP 2FA disabled.');
    onRefreshMe();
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
              <div className="bg-white p-3 rounded-lg inline-block" dangerouslySetInnerHTML={{ __html: wgOutput.qr_svg }} />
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
                      onClick={() => apiFetch(`/self/wg-configs/${selectedTenant}/${c.id}`, { method: 'DELETE' }).then(loadAll)}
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
              <button onClick={() => apiFetch(`/self/passkeys/${pk.id}`, { method: 'DELETE' }).then(onRefreshMe)} className="text-red-400">
                <Trash2 className="w-4 h-4" />
              </button>
            </div>
          ))}
          <div className="pt-3 border-t border-slate-500/20">
            {user.totp_enabled ? (
              <div className="flex items-center justify-between">
                <span className="text-sm text-emerald-400 flex items-center gap-1.5"><KeyRound className="w-4 h-4" /> TOTP Authenticator Enabled</span>
                <button onClick={disableTotp} className="text-xs text-red-400 hover:underline">Disable TOTP</button>
              </div>
            ) : (
              <div className="space-y-3">
                <button onClick={startTotp} className="px-4 py-2 rounded-lg border border-sky-500/40 text-sm">Enable TOTP Authenticator</button>
                {totpSetup && (
                  <div className="p-4 rounded-xl border border-slate-500/20 space-y-3">
                    <div className="bg-white p-2 rounded inline-block" dangerouslySetInnerHTML={{ __html: totpSetup.qr_svg }} />
                    <div className="text-xs font-mono">Secret: {totpSetup.secret}</div>
                    <div className="text-xs">Recovery Codes: <span className="font-mono">{totpSetup.recovery_codes.join(', ')}</span></div>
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
          {resources.length > 0 && devices.length > 0 ? (
            <form onSubmit={submitJit} className="space-y-3">
              <div className="grid grid-cols-2 gap-2">
                <select className="tb-input" value={jitDevice} onChange={(e) => setJitDevice(e.target.value)}>
                  {devices.map((d) => <option key={d.device.id} value={d.device.id}>{d.device.name}</option>)}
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
                <button onClick={() => apiFetch(`/self/sessions/${s.id}`, { method: 'DELETE' }).then(loadAll)} className="text-red-400 hover:underline">Revoke</button>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
