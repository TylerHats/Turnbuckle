import React, { useEffect, useState } from 'react';
import {
  Network, Users, Ticket, Clock, Globe, Sliders, ShieldAlert, FileCheck2, Copy, Trash2, CheckCircle2
} from 'lucide-react';
import { apiFetch } from '../api';
import type { DeviceRecord, TenantRecord } from '../types';

interface Props {
  tenantId: string;
}

const DEVICE_STATE_LABELS: Record<string, string> = {
  active: 'Active',
  floating_unassigned: 'Awaiting Sign-In',
  paused_reauth: 'Sign-In Required',
  pending_approval: 'Pending Approval',
  paused_posture: 'Compliance Check Required',
  revoked: 'Revoked'
};

export const TenantConsole: React.FC<Props> = ({ tenantId }) => {
  const [tab, setTab] = useState<'devices' | 'users' | 'tokens' | 'session' | 'dns' | 'modules' | 'zt' | 'audit'>('devices');
  const [tenant, setTenant] = useState<TenantRecord | null>(null);
  const [devices, setDevices] = useState<{ device: DeviceRecord; online: boolean }[]>([]);
  const [users, setUsers] = useState<{ user: any; membership: any }[]>([]);
  const [roles, setRoles] = useState<any[]>([]);
  const [tokens, setTokens] = useState<any[]>([]);
  const [acls, setAcls] = useState<any[]>([]);
  const [resources, setResources] = useState<any[]>([]);
  const [jits, setJits] = useState<any[]>([]);
  const [audits, setAudits] = useState<any[]>([]);
  const [msg, setMsg] = useState<string | null>(null);

  // Forms
  const [newUserEmail, setNewUserEmail] = useState('');
  const [newUserPw, setNewUserPw] = useState('');
  const [newUserRole, setNewUserRole] = useState('role-user');

  const [tokLabel, setTokLabel] = useState('');
  const [tokBoundUser, setTokBoundUser] = useState('');
  const [tokMaxUses, setTokMaxUses] = useState(1);
  const [tokAllowEscape, setTokAllowEscape] = useState(false);
  const [tokAllowExit, setTokAllowExit] = useState(false);
  const [createdTokenRes, setCreatedTokenRes] = useState<any | null>(null);

  const [newRulePattern, setNewRulePattern] = useState('');
  const [newRuleName, setNewRuleName] = useState('');
  const [newRuleType, setNewRuleType] = useState<'local_subnet_cidr' | 'adapter_name' | 'dns_suffix'>('local_subnet_cidr');
  const [newRuleAction, setNewRuleAction] = useState<'bypass_vpn_dns' | 'pause_tunnel' | 'split_tunnel_local'>('bypass_vpn_dns');

  const [fqdnName, setFqdnName] = useState('');
  const [fqdnPattern, setFqdnPattern] = useState('');
  const [fqdnPorts, setFqdnPorts] = useState('');
  const [fqdnEscapeId, setFqdnEscapeId] = useState('');

  async function loadTenantData() {
    const [t, d, u, r, tk, a, res, j, au] = await Promise.all([
      apiFetch<TenantRecord>(`/tenants/${tenantId}`),
      apiFetch<{ device: DeviceRecord; online: boolean }[]>(`/tenants/${tenantId}/devices`).catch(() => []),
      apiFetch<any[]>(`/tenants/${tenantId}/users`).catch(() => []),
      apiFetch<any[]>(`/tenants/${tenantId}/roles`).catch(() => []),
      apiFetch<any[]>(`/tenants/${tenantId}/enrollment-tokens`).catch(() => []),
      apiFetch<any[]>(`/tenants/${tenantId}/acls`).catch(() => []),
      apiFetch<any[]>(`/tenants/${tenantId}/resources`).catch(() => []),
      apiFetch<any[]>(`/tenants/${tenantId}/jit`).catch(() => []),
      apiFetch<any[]>(`/tenants/${tenantId}/audit`).catch(() => [])
    ]);
    setTenant(t);
    setDevices(d);
    setUsers(u);
    setRoles(r);
    setTokens(tk);
    setAcls(a);
    setResources(res);
    setJits(j);
    setAudits(au);
  }

  useEffect(() => {
    loadTenantData();
  }, [tenantId]);

  async function saveTenant(updated: TenantRecord) {
    const saved = await apiFetch<TenantRecord>(`/tenants/${tenantId}`, {
      method: 'PUT',
      body: JSON.stringify(updated)
    });
    setTenant(saved);
    setMsg('Tenant configuration saved and pushed to connected endpoints.');
  }

  async function updateDevice(devId: string, patch: any) {
    await apiFetch(`/tenants/${tenantId}/devices/${devId}`, {
      method: 'PUT',
      body: JSON.stringify(patch)
    });
    loadTenantData();
  }

  async function createToken(e: React.FormEvent) {
    e.preventDefault();
    const res = await apiFetch(`/tenants/${tenantId}/enrollment-tokens`, {
      method: 'POST',
      body: JSON.stringify({
        label: tokLabel.trim() || 'Deployment',
        bound_user_id: tokBoundUser || null,
        max_uses: tokMaxUses,
        auto_approve: true,
        allow_escape: tokAllowEscape,
        allow_exit: tokAllowExit
      })
    });
    setCreatedTokenRes(res);
    loadTenantData();
  }

  if (!tenant) return <div className="p-8 text-sm opacity-75">Loading tenant workspace...</div>;

  const tabs = [
    { id: 'devices', label: 'Topology & Devices', icon: Network },
    { id: 'users', label: 'Users & Roles', icon: Users },
    { id: 'tokens', label: 'Deployment Tokens', icon: Ticket },
    { id: 'session', label: 'Session & Re-Auth', icon: Clock },
    { id: 'dns', label: 'Smart DNS & Bypass', icon: Globe },
    { id: 'modules', label: 'Enterprise Modules', icon: Sliders },
    { id: 'zt', label: 'Zero-Trust & Apps', icon: ShieldAlert },
    { id: 'audit', label: 'Audit Log', icon: FileCheck2 }
  ] as const;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold">{tenant.name}</h2>
          <p className="text-xs opacity-70 font-mono">Slug: {tenant.slug} · Isolated Overlay CIDR: {tenant.overlay_cidr}</p>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {tabs.map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                onClick={() => setTab(t.id)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 transition ${
                  tab === t.id ? 'tb-btn-primary shadow' : 'tb-glass opacity-80 hover:opacity-100'
                }`}
              >
                <Icon className="w-3.5 h-3.5" /> {t.label}
              </button>
            );
          })}
        </div>
      </div>

      {msg && <div className="p-3 rounded-xl bg-emerald-500/15 border border-emerald-500/35 text-emerald-400 text-xs">{msg}</div>}

      {tab === 'devices' && (
        <div className="space-y-5">
          <div className="tb-glass rounded-2xl p-5">
            <div className="text-sm font-semibold mb-3">Live Tenant Mesh Topology ({devices.length} endpoints)</div>
            <svg viewBox="0 0 720 180" className="w-full h-44 rounded-xl bg-slate-950/30 border border-slate-500/20">
              <circle cx="360" cy="90" r="26" fill="var(--tb-primary)" opacity="0.9" />
              <text x="360" y="94" textAnchor="middle" fill="white" fontSize="10" fontWeight="bold">Mesh Hub</text>
              {devices.slice(0, 10).map(({ device, online }, i) => {
                const angle = (i / Math.max(1, Math.min(devices.length, 10))) * Math.PI * 2;
                const x = 360 + Math.cos(angle) * 230;
                const y = 90 + Math.sin(angle) * 62;
                return (
                  <g key={device.id}>
                    <line
                      x1="360"
                      y1="90"
                      x2={x}
                      y2={y}
                      stroke={device.state === 'active' && online ? '#2DD4BF' : '#64748B'}
                      strokeDasharray={device.state === 'floating_unassigned' ? '4 4' : undefined}
                      strokeWidth="1.8"
                    />
                    <circle cx={x} cy={y} r="13" fill={online ? '#0EA5E9' : '#475569'} />
                    <text x={x} y={y + 24} textAnchor="middle" fill="currentColor" fontSize="9">{device.name}</text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="tb-glass rounded-2xl p-5 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="opacity-70 border-b border-slate-500/20">
                <tr>
                  <th className="py-2 pr-3">Endpoint</th>
                  <th className="py-2 pr-3">Overlay IP</th>
                  <th className="py-2 pr-3">State</th>
                  <th className="py-2 pr-3">Owner / Floating</th>
                  <th className="py-2 pr-3">Escape / Exit / HA</th>
                  <th className="py-2">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-500/15">
                {devices.map(({ device, online }) => (
                  <tr key={device.id}>
                    <td className="py-3 pr-3 font-medium">
                      <span className={`inline-block w-2 h-2 rounded-full mr-1.5 ${online ? 'bg-emerald-400' : 'bg-slate-400'}`} />
                      {device.name}
                      <div className="text-[10px] opacity-65">{device.os}/{device.arch} · v{device.agent_version}</div>
                    </td>
                    <td className="py-3 pr-3 font-mono">{device.overlay_ip}</td>
                    <td className="py-3 pr-3">
                      <span className="px-2 py-0.5 rounded bg-sky-500/15 text-sky-400">{DEVICE_STATE_LABELS[device.state] || device.state}</span>
                    </td>
                    <td className="py-3 pr-3">
                      {device.owner_user_id ? (
                        users.find((u) => u.user.id === device.owner_user_id)?.user.email || device.owner_user_id
                      ) : (
                        <select
                          className="tb-input py-1 text-xs"
                          defaultValue=""
                          onChange={(e) => {
                            if (e.target.value) updateDevice(device.id, { owner_user_id: e.target.value, state: 'active' });
                          }}
                        >
                          <option value="">Unassigned (Assign User...)</option>
                          {users.map((u) => <option key={u.user.id} value={u.user.id}>{u.user.email}</option>)}
                        </select>
                      )}
                    </td>
                    <td className="py-3 pr-3 space-y-1">
                      <label className="flex items-center gap-1.5">
                        <input
                          type="checkbox"
                          checked={device.is_escape_endpoint}
                          onChange={(e) => {
                            const routes = e.target.checked
                              ? (prompt('Advertised local CIDR routes (comma-separated):', device.advertised_routes.join(',')) || '').split(',').map((s) => s.trim()).filter(Boolean)
                              : [];
                            updateDevice(device.id, { is_escape_endpoint: e.target.checked, advertised_routes: routes });
                          }}
                        />
                        Escape (Prio {device.escape_priority})
                      </label>
                      <label className="flex items-center gap-1.5">
                        <input
                          type="checkbox"
                          checked={device.is_exit_node}
                          onChange={(e) => updateDevice(device.id, { is_exit_node: e.target.checked })}
                        />
                        Exit Node
                      </label>
                    </td>
                    <td className="py-3 flex gap-2">
                      {device.state === 'pending_approval' && (
                        <button onClick={() => updateDevice(device.id, { state: 'active' })} className="px-2 py-1 rounded bg-emerald-500/20 text-emerald-400">Approve</button>
                      )}
                      {device.state !== 'revoked' && (
                        <button onClick={() => updateDevice(device.id, { state: 'revoked' })} className="px-2 py-1 rounded bg-amber-500/20 text-amber-400">Revoke</button>
                      )}
                      <button onClick={() => apiFetch(`/tenants/${tenantId}/devices/${device.id}`, { method: 'DELETE' }).then(loadTenantData)} className="text-red-400">
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'users' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h3 className="font-semibold">Add / Assign Tenant User</h3>
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
            <input className="tb-input" placeholder="Email" value={newUserEmail} onChange={(e) => setNewUserEmail(e.target.value)} />
            <input className="tb-input" type="password" placeholder="Password (new local user)" value={newUserPw} onChange={(e) => setNewUserPw(e.target.value)} />
            <select className="tb-input" value={newUserRole} onChange={(e) => setNewUserRole(e.target.value)}>
              {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
            </select>
            <button
              onClick={async () => {
                await apiFetch(`/tenants/${tenantId}/users`, {
                  method: 'POST',
                  body: JSON.stringify({ email: newUserEmail, password: newUserPw || undefined, role_id: newUserRole })
                });
                setNewUserEmail('');
                setNewUserPw('');
                loadTenantData();
              }}
              className="px-4 py-2 rounded-lg tb-btn-primary text-sm font-medium"
            >
              Add User
            </button>
          </div>
          <div className="divide-y divide-slate-500/15">
            {users.map(({ user, membership }) => (
              <div key={user.id} className="py-2.5 flex items-center justify-between text-sm">
                <div>{user.email} <span className="text-xs opacity-60">({user.auth_source})</span></div>
                <span className="px-2 py-0.5 rounded bg-sky-500/15 text-sky-400 text-xs">{membership.role_name}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'tokens' && (
        <div className="tb-glass rounded-2xl p-6 space-y-5">
          <div>
            <h3 className="font-semibold">Generate Pre-Configured Installer Link</h3>
            <p className="text-xs opacity-70">Leave "Bind to Specific User" blank to create an unassigned installer package that requires user sign-in before granting network access.</p>
          </div>
          <form onSubmit={createToken} className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <input className="tb-input" value={tokLabel} onChange={(e) => setTokLabel(e.target.value)} placeholder="Deployment label" />
            <select className="tb-input" value={tokBoundUser} onChange={(e) => setTokBoundUser(e.target.value)}>
              <option value="">Unassigned Device Slot (User Sign-In Required)</option>
              {users.map((u) => <option key={u.user.id} value={u.user.id}>Bind to {u.user.email}</option>)}
            </select>
            <input type="number" className="tb-input" value={tokMaxUses} onChange={(e) => setTokMaxUses(Number(e.target.value))} min={0} placeholder="Max Uses (0 = unlimited)" />
            <div className="flex items-center gap-4 text-xs">
              <label className="flex items-center gap-1.5"><input type="checkbox" checked={tokAllowEscape} onChange={(e) => setTokAllowEscape(e.target.checked)} /> Allow Escape Routes</label>
              <label className="flex items-center gap-1.5"><input type="checkbox" checked={tokAllowExit} onChange={(e) => setTokAllowExit(e.target.checked)} /> Allow Exit Node</label>
            </div>
            <button type="submit" className="sm:col-span-2 py-2 rounded-lg tb-btn-primary text-sm font-medium">Create Pre-Keyed Token & Download Links</button>
          </form>

          {createdTokenRes && (
            <div className="p-4 rounded-xl border border-emerald-500/40 bg-emerald-500/10 space-y-2 text-xs">
              <div className="font-semibold text-emerald-400">Token Created: <code className="font-mono">{createdTokenRes.plaintext_token}</code></div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {Object.entries(createdTokenRes.download_urls).map(([k, url]) => (
                  <a key={k} href={String(url)} className="p-2 rounded bg-slate-900/50 hover:bg-slate-900/80 flex items-center justify-between">
                    <span>Download {k}</span> <Copy className="w-3.5 h-3.5" />
                  </a>
                ))}
              </div>
            </div>
          )}

          <div className="space-y-2 pt-2 border-t border-slate-500/20">
            {tokens.map(({ token, prekeyed_base }) => (
              <div key={token.id} className="p-3 rounded-xl border border-slate-500/20 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div>
                  <div className="font-medium">{token.label} · {token.bound_user_id ? 'User-Bound' : 'Unassigned Slot'}</div>
                  <div className="opacity-70">Uses: {token.use_count}/{token.max_uses || '∞'} {token.revoked_at ? '· REVOKED' : ''}</div>
                </div>
                <div className="flex gap-2">
                  {prekeyed_base && !token.revoked_at && (
                    <a href={`${prekeyed_base}/windows/amd64`} className="px-2.5 py-1 rounded bg-sky-500/20 text-sky-400">Win EXE</a>
                  )}
                  {!token.revoked_at && (
                    <button onClick={() => apiFetch(`/tenants/${tenantId}/enrollment-tokens/${token.id}`, { method: 'DELETE' }).then(loadTenantData)} className="text-red-400 hover:underline">Revoke</button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'session' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h3 className="font-semibold">Endpoint Session Re-Authentication Policy</h3>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs mb-1">Session Mode</label>
              <select
                className="tb-input"
                value={tenant.session_policy.mode}
                onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, mode: e.target.value as any } })}
              >
                <option value="rolling_window">Rolling Inactivity Window (Workday friendly)</option>
                <option value="fixed">Fixed Max Lifetime</option>
                <option value="always_on">Always-On (No periodic re-authentication)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs mb-1">Rolling Idle Timeout (hours)</label>
              <input
                type="number"
                className="tb-input"
                value={Math.round(tenant.session_policy.idle_timeout_secs / 3600)}
                onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, idle_timeout_secs: Number(e.target.value) * 3600 } })}
              />
            </div>
            <div>
              <label className="block text-xs mb-1">Hard Max Lifetime Cap (hours, 0=none)</label>
              <input
                type="number"
                className="tb-input"
                value={tenant.session_policy.max_lifetime_secs ? Math.round(tenant.session_policy.max_lifetime_secs / 3600) : 0}
                onChange={(e) => {
                  const h = Number(e.target.value);
                  setTenant({ ...tenant, session_policy: { ...tenant.session_policy, max_lifetime_secs: h > 0 ? h * 3600 : null } });
                }}
              />
            </div>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <label className="flex items-center gap-2"><input type="checkbox" checked={tenant.session_policy.require_mfa} onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, require_mfa: e.target.checked } })} /> Require MFA</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={tenant.session_policy.require_passkey} onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, require_passkey: e.target.checked } })} /> Require Passkey</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={tenant.session_policy.require_oidc} onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, require_oidc: e.target.checked } })} /> Require OIDC SSO</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={tenant.session_policy.require_admin_device_approval} onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, require_admin_device_approval: e.target.checked } })} /> Require Device Approval</label>
          </div>
          <button onClick={() => saveTenant(tenant)} className="px-5 py-2 rounded-lg tb-btn-primary text-sm font-medium">Save Session Policy</button>
        </div>
      )}

      {tab === 'dns' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h3 className="font-semibold">Smart & Conditional DNS + Local Network Bypass</h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={tenant.dns_policy.use_vpn_dns} onChange={(e) => setTenant({ ...tenant, dns_policy: { ...tenant.dns_policy, use_vpn_dns: e.target.checked } })} />
              Use VPN DNS on connected endpoints
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={tenant.dns_policy.kill_switch_enabled} onChange={(e) => setTenant({ ...tenant, dns_policy: { ...tenant.dns_policy, kill_switch_enabled: e.target.checked } })} />
              Enable Strict Kill Switch off trusted networks
            </label>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs mb-1">Upstream DNS Servers (comma-separated)</label>
              <input
                className="tb-input"
                value={tenant.dns_policy.upstream_servers.join(', ')}
                onChange={(e) => setTenant({ ...tenant, dns_policy: { ...tenant.dns_policy, upstream_servers: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) } })}
              />
            </div>
            <div>
              <label className="block text-xs mb-1">Split-DNS Domains (comma-separated)</label>
              <input
                className="tb-input"
                value={tenant.dns_policy.split_domains.join(', ')}
                onChange={(e) => setTenant({ ...tenant, dns_policy: { ...tenant.dns_policy, split_domains: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) } })}
              />
            </div>
          </div>

          <div className="pt-3 border-t border-slate-500/20 space-y-3">
            <div className="text-sm font-medium">Conditional Local Network / Adapter Rules</div>
            <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
              <input className="tb-input" placeholder="Rule name" value={newRuleName} onChange={(e) => setNewRuleName(e.target.value)} />
              <select className="tb-input" value={newRuleType} onChange={(e) => setNewRuleType(e.target.value as any)}>
                <option value="local_subnet_cidr">Local Subnet CIDR</option>
                <option value="adapter_name">Adapter Name</option>
                <option value="dns_suffix">Local DNS Suffix</option>
              </select>
              <input className="tb-input" placeholder="Subnet CIDR, adapter name, or domain suffix" value={newRulePattern} onChange={(e) => setNewRulePattern(e.target.value)} />
              <select className="tb-input" value={newRuleAction} onChange={(e) => setNewRuleAction(e.target.value as any)}>
                <option value="bypass_vpn_dns">Bypass VPN DNS</option>
                <option value="pause_tunnel">Auto-Pause Tunnel</option>
                <option value="split_tunnel_local">Split-Tunnel Local</option>
              </select>
              <button
                onClick={() => {
                  if (!newRuleName.trim() || !newRulePattern.trim()) return;
                  const rule = {
                    id: crypto.randomUUID(),
                    name: newRuleName.trim(),
                    match_type: newRuleType,
                    pattern: newRulePattern.trim(),
                    action: newRuleAction,
                    enabled: true
                  };
                  setTenant({ ...tenant, dns_policy: { ...tenant.dns_policy, local_bypass_rules: [...tenant.dns_policy.local_bypass_rules, rule] } });
                  setNewRuleName('');
                  setNewRulePattern('');
                }}
                className="px-3 py-2 rounded-lg border border-sky-500/40 text-xs font-medium"
              >
                Add Rule
              </button>
            </div>
            {tenant.dns_policy.local_bypass_rules.map((r) => (
              <div key={r.id} className="flex items-center justify-between text-xs p-2.5 rounded-lg border border-slate-500/20">
                <span><strong>{r.name}</strong> · {r.match_type} = <code>{r.pattern}</code> → <span className="text-sky-400">{r.action}</span></span>
                <button
                  onClick={() => setTenant({ ...tenant, dns_policy: { ...tenant.dns_policy, local_bypass_rules: tenant.dns_policy.local_bypass_rules.filter((x) => x.id !== r.id) } })}
                  className="text-red-400"
                >
                  Remove
                </button>
              </div>
            ))}
          </div>
          <button onClick={() => saveTenant(tenant)} className="px-5 py-2 rounded-lg tb-btn-primary text-sm font-medium">Save DNS & Bypass Policy</button>
        </div>
      )}

      {tab === 'modules' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <h3 className="font-semibold">Optional Per-Tenant Enterprise Modules</h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm">
            {([
              ['zero_trust_acls', 'Zero-Trust Micro-Segmentation ACLs (off = flat Standard VPN)'],
              ['fqdn_app_resources', 'Private App & Domain Resources'],
              ['ha_escape_failover', 'HA Escape Endpoint Primary/Fallback Failover'],
              ['device_posture_checks', 'Device Posture Checks & Quarantine'],
              ['trusted_network_auto_pause', 'Trusted-Network Auto-Pause & Kill Switch'],
              ['internal_mesh_dns', 'Internal Mesh Private DNS (*.turnbuckle.internal)'],
              ['jit_temporary_access', 'Just-In-Time (JIT) Temporary Access Workflow'],
              ['standard_wg_config_export', 'Manual WireGuard Config & QR Export'],
              ['audit_logs_siem_alerts', 'Tenant Audit Logs & SIEM Alerts'],
              ['self_service_password_reset', 'Self-Service Email Password Resets']
            ] as const).map(([key, label]) => (
              <label key={key} className="flex items-center gap-2.5 p-3 rounded-xl border border-slate-500/20 cursor-pointer">
                <input
                  type="checkbox"
                  checked={tenant.modules[key]}
                  onChange={(e) => setTenant({ ...tenant, modules: { ...tenant.modules, [key]: e.target.checked } })}
                />
                <span>{label}</span>
              </label>
            ))}
          </div>
          <button onClick={() => saveTenant(tenant)} className="px-5 py-2 rounded-lg tb-btn-primary text-sm font-medium">Save Module Flags</button>
        </div>
      )}

      {tab === 'zt' && (
        <div className="space-y-5">
          <div className="tb-glass rounded-2xl p-6 space-y-3">
            <h3 className="font-semibold">Private App & Domain Resources</h3>
            <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
              <input className="tb-input" placeholder="App Name" value={fqdnName} onChange={(e) => setFqdnName(e.target.value)} />
              <input className="tb-input" placeholder="Hostname or pattern (e.g. *.internal.domain)" value={fqdnPattern} onChange={(e) => setFqdnPattern(e.target.value)} />
              <input className="tb-input" placeholder="Ports (e.g. 443, 5432)" value={fqdnPorts} onChange={(e) => setFqdnPorts(e.target.value)} />
              <select className="tb-input" value={fqdnEscapeId} onChange={(e) => setFqdnEscapeId(e.target.value)}>
                <option value="">Select Escape Connector...</option>
                {devices.filter((d) => d.device.is_escape_endpoint).map((d) => (
                  <option key={d.device.id} value={d.device.id}>{d.device.name}</option>
                ))}
              </select>
              <button
                onClick={async () => {
                  const portList = fqdnPorts.split(',').map((s) => s.trim()).filter(Boolean);
                  await apiFetch(`/tenants/${tenantId}/resources`, {
                    method: 'POST',
                    body: JSON.stringify({
                      name: fqdnName,
                      fqdn_pattern: fqdnPattern,
                      ports: portList.length > 0 ? portList : ['*'],
                      escape_device_ids: fqdnEscapeId ? [fqdnEscapeId] : [],
                      allowed_groups: [],
                      enabled: true
                    })
                  });
                  setFqdnName('');
                  setFqdnPattern('');
                  setFqdnPorts('');
                  loadTenantData();
                }}
                className="px-3 py-2 rounded-lg tb-btn-primary text-xs font-medium"
              >
                Add Resource
              </button>
            </div>
            {resources.map((r) => (
              <div key={r.id} className="flex items-center justify-between text-xs p-2.5 rounded-lg border border-slate-500/20">
                <span><strong>{r.name}</strong> · <code>{r.fqdn_pattern}</code> (ports: {r.ports.join(', ')})</span>
                <button onClick={() => apiFetch(`/tenants/${tenantId}/resources/${r.id}`, { method: 'DELETE' }).then(loadTenantData)} className="text-red-400">Delete</button>
              </div>
            ))}
          </div>

          <div className="tb-glass rounded-2xl p-6 space-y-3">
            <h3 className="font-semibold">Zero-Trust ACL Rules ({acls.length}) & JIT Approval Queue ({jits.length})</h3>
            <button
              onClick={async () => {
                await apiFetch(`/tenants/${tenantId}/acls`, {
                  method: 'POST',
                  body: JSON.stringify({
                    priority: 100,
                    action: 'allow',
                    src_selector: { all: true },
                    dst_selector: { all: true },
                    protocols: ['tcp', 'udp'],
                    ports: ['*'],
                    enabled: true,
                    description: 'Allow tenant mesh baseline'
                  })
                });
                loadTenantData();
              }}
              className="px-3 py-1.5 rounded-lg border border-sky-500/40 text-xs"
            >
              + Add Baseline Allow Rule
            </button>
            {acls.map((a) => (
              <div key={a.id} className="flex items-center justify-between text-xs p-2 rounded border border-slate-500/20">
                <span>[{a.priority}] {a.action.toUpperCase()} — {a.description}</span>
                <button onClick={() => apiFetch(`/tenants/${tenantId}/acls/${a.id}`, { method: 'DELETE' }).then(loadTenantData)} className="text-red-400">Delete</button>
              </div>
            ))}
            {jits.map((j) => (
              <div key={j.id} className="flex items-center justify-between text-xs p-2.5 rounded-lg border border-slate-500/20">
                <span>JIT: {j.reason} ({j.status})</span>
                {j.status === 'pending' && (
                  <div className="flex gap-2">
                    <button onClick={() => apiFetch(`/tenants/${tenantId}/jit/${j.id}`, { method: 'POST', body: JSON.stringify({ approve: true }) }).then(loadTenantData)} className="text-emerald-400 flex items-center gap-1"><CheckCircle2 className="w-3.5 h-3.5" /> Approve</button>
                    <button onClick={() => apiFetch(`/tenants/${tenantId}/jit/${j.id}`, { method: 'POST', body: JSON.stringify({ approve: false }) }).then(loadTenantData)} className="text-red-400">Deny</button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'audit' && (
        <div className="tb-glass rounded-2xl p-6 space-y-2">
          <h3 className="font-semibold mb-3">Tenant Tamper-Evident Audit Log</h3>
          {audits.map((a) => (
            <div key={a.id} className="text-xs p-2.5 rounded-lg border border-slate-500/20 flex flex-wrap justify-between gap-2">
              <span><strong>{a.action}</strong> · {a.actor_email || 'system'} → {a.target_type} ({a.target_id || '-'})</span>
              <span className="font-mono opacity-65">#{a.seq} · {a.created_at}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
