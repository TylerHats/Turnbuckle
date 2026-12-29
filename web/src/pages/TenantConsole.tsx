import React, { useEffect, useState } from 'react';
import {
  Network, Users, Ticket, Clock, Globe, Sliders, ShieldAlert, FileCheck2, Trash2, CheckCircle2, Download, RefreshCw
} from 'lucide-react';
import { apiFetch, csvCell, randomId } from '../api';
import type { DeviceRecord, TenantRecord } from '../types';
import { VisualOrCodeEditor } from '../components/VisualOrCodeEditor';
import { ModalDialog } from '../components/ModalDialog';
import { ConfirmDialog } from '../components/ConfirmDialog';

const TENANT_ROLE_PERMISSIONS = [
  'tenant_settings_read',
  'tenant_settings_write',
  'tenant_users_manage',
  'tenant_roles_manage',
  'tenant_devices_read',
  'tenant_devices_approve',
  'tenant_devices_manage',
  'tenant_prekeyed_tokens_manage',
  'tenant_modules_manage',
  'tenant_acl_manage',
  'tenant_resources_manage',
  'tenant_dns_manage',
  'tenant_posture_manage',
  'tenant_jit_approve',
  'tenant_audit_read',
  'tenant_wg_config_manage',
  'self_devices_manage',
  'self_wg_config_create',
  'self_jit_request',
  'self_mfa_manage'
] as const;

interface AclDraft {
  priority: number;
  action: 'allow' | 'deny';
  src_mode: 'all' | 'tag' | 'user_id' | 'device_id';
  src_value: string;
  dst_mode: 'all' | 'tag' | 'user_id' | 'device_id';
  dst_value: string;
  protocols: string[];
  ports: string[];
  enabled: boolean;
  description: string;
}

const selectorToObj = (mode: AclDraft['src_mode'], value: string) => {
  if (mode === 'all' || !value.trim()) return { all: true };
  return { [mode]: value.trim() };
};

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
  const [err, setErr] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [confirmState, setConfirmState] = useState<{ open: boolean; title: string; description: string; onConfirm: () => void }>({
    open: false,
    title: '',
    description: '',
    onConfirm: () => {}
  });

  // Forms & filters
  const [devSearch, setDevSearch] = useState('');
  const [devStateFilter, setDevStateFilter] = useState('');
  const [devPage, setDevPage] = useState(1);
  const [escapeModalDevice, setEscapeModalDevice] = useState<DeviceRecord | null>(null);
  const [escapeRoutesInput, setEscapeRoutesInput] = useState('');
  const [escapePriorityInput, setEscapePriorityInput] = useState(100);

  const [newUserEmail, setNewUserEmail] = useState('');
  const [newUserPw, setNewUserPw] = useState('');
  const [newUserRole, setNewUserRole] = useState('role-user');
  const [customRoleDraft, setCustomRoleDraft] = useState<{
    name: string;
    description: string;
    permissions: string[];
  }>({
    name: '',
    description: '',
    permissions: ['tenant_devices_read', 'self_devices_manage', 'self_wg_config_create', 'self_jit_request', 'self_mfa_manage']
  });

  const [newDnsHostname, setNewDnsHostname] = useState('');
  const [newDnsType, setNewDnsType] = useState<'A' | 'AAAA' | 'CNAME'>('A');
  const [newDnsValue, setNewDnsValue] = useState('');
  const [newDnsTtl, setNewDnsTtl] = useState(60);

  const [aclDraft, setAclDraft] = useState<AclDraft>({
    priority: 100,
    action: 'allow',
    src_mode: 'all',
    src_value: '',
    dst_mode: 'all',
    dst_value: '',
    protocols: ['tcp', 'udp'],
    ports: ['*'],
    enabled: true,
    description: 'Custom Zero-Trust rule'
  });

  const [auditSearch, setAuditSearch] = useState('');
  const [auditPage, setAuditPage] = useState(1);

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
    setLoadError(null);
    try {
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
    } catch (e: any) {
      setLoadError(e?.message || 'Failed to load tenant workspace.');
    }
  }

  useEffect(() => {
    loadTenantData();
  }, [tenantId]);

  async function saveTenant(updated: TenantRecord) {
    setErr(null);
    try {
      const saved = await apiFetch<TenantRecord>(`/tenants/${tenantId}`, {
        method: 'PUT',
        body: JSON.stringify(updated)
      });
      setTenant(saved);
      setMsg('Tenant configuration saved and pushed to connected endpoints.');
    } catch (e: any) {
      setErr(e?.message || 'Failed to save tenant configuration');
    }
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

  if (!tenant) {
    return (
      <div className="p-8 space-y-3">
        {loadError ? (
          <div className="p-3 rounded-lg bg-red-500/15 border border-red-500/40 text-red-600 dark:text-red-400 text-xs flex items-center justify-between gap-2">
            <span>{loadError}</span>
            <button type="button" onClick={loadTenantData} className="px-2.5 py-1 rounded bg-red-600 text-white font-medium">Retry</button>
          </div>
        ) : (
          <div className="text-sm opacity-75">Loading tenant workspace...</div>
        )}
      </div>
    );
  }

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
      {err && <div className="p-3 rounded-xl bg-red-500/15 border border-red-500/35 text-red-400 text-xs">{err}</div>}

      {tab === 'devices' && (() => {
        const filteredDevices = devices.filter(({ device }) => {
          if (devStateFilter && device.state !== devStateFilter) return false;
          const q = devSearch.trim().toLowerCase();
          if (!q) return true;
          return `${device.name} ${device.overlay_ip} ${device.os} ${device.arch} ${(device.tags || []).join(' ')}`.toLowerCase().includes(q);
        });
        const pageSize = 20;
        const totalPages = Math.max(1, Math.ceil(filteredDevices.length / pageSize));
        const curPage = Math.min(devPage, totalPages);
        const pageDevices = filteredDevices.slice((curPage - 1) * pageSize, curPage * pageSize);

        return (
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

          <div className="tb-glass rounded-2xl p-5 space-y-3 overflow-x-auto">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <input className="tb-input sm:col-span-2 text-xs" placeholder="Search endpoints by name, IP, OS, or tag..." value={devSearch} onChange={(e) => { setDevSearch(e.target.value); setDevPage(1); }} />
              <select className="tb-input text-xs" value={devStateFilter} onChange={(e) => { setDevStateFilter(e.target.value); setDevPage(1); }}>
                <option value="">All States ({devices.length})</option>
                {Object.entries(DEVICE_STATE_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select>
            </div>
            <table className="w-full text-left text-xs">
              <thead className="opacity-70 border-b border-slate-500/20">
                <tr>
                  <th className="py-2 pr-3">Endpoint</th>
                  <th className="py-2 pr-3">Overlay IP</th>
                  <th className="py-2 pr-3">Telemetry</th>
                  <th className="py-2 pr-3">State</th>
                  <th className="py-2 pr-3">Owner / Floating</th>
                  <th className="py-2 pr-3">Escape / Exit / HA</th>
                  <th className="py-2">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-500/15">
                {pageDevices.map(({ device, online }) => (
                  <tr key={device.id}>
                    <td className="py-3 pr-3 font-medium">
                      <span className={`inline-block w-2 h-2 rounded-full mr-1.5 ${online ? 'bg-emerald-400' : 'bg-slate-400'}`} />
                      {device.name}
                      <div className="text-[10px] opacity-65">{device.os}/{device.arch} · v{device.agent_version}</div>
                    </td>
                    <td className="py-3 pr-3 font-mono">{device.overlay_ip}</td>
                    <td className="py-3 pr-3 font-mono text-[11px] opacity-80">
                      <div>{(device.transport_mode || 'direct').toUpperCase()}{typeof device.last_rtt_ms === 'number' ? ` · ${device.last_rtt_ms}ms` : ''}</div>
                      <div>
                        {typeof device.last_handshake_age_secs === 'number' ? `HS ${device.last_handshake_age_secs}s` : 'HS -'} · ↓{Math.round((device.last_rx_bytes || 0) / 1024)}K ↑{Math.round((device.last_tx_bytes || 0) / 1024)}K
                      </div>
                    </td>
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
                      <div className="flex items-center gap-1.5">
                        <input
                          type="checkbox"
                          checked={device.is_escape_endpoint}
                          onChange={(e) => {
                            if (e.target.checked) {
                              setEscapeModalDevice(device);
                              setEscapeRoutesInput((device.advertised_routes || []).join(', '));
                              setEscapePriorityInput(device.escape_priority || 100);
                            } else {
                              updateDevice(device.id, { is_escape_endpoint: false, advertised_routes: [] });
                            }
                          }}
                        />
                        <button
                          type="button"
                          onClick={() => {
                            setEscapeModalDevice(device);
                            setEscapeRoutesInput((device.advertised_routes || []).join(', '));
                            setEscapePriorityInput(device.escape_priority || 100);
                          }}
                          className="hover:underline text-left"
                        >
                          Escape (Prio {device.escape_priority})
                        </button>
                      </div>
                      <label className="flex items-center gap-1.5">
                        <input
                          type="checkbox"
                          checked={device.is_exit_node}
                          onChange={(e) => updateDevice(device.id, { is_exit_node: e.target.checked })}
                        />
                        Exit Node
                      </label>
                    </td>
                    <td className="py-3 flex flex-wrap gap-1.5 items-center">
                      {device.state === 'pending_approval' && (
                        <button onClick={() => updateDevice(device.id, { state: 'active' })} className="px-2 py-1 rounded bg-emerald-500/20 text-emerald-400">Approve</button>
                      )}
                      {device.state !== 'revoked' && (
                        <button
                          type="button"
                          onClick={() => setConfirmState({
                            open: true,
                            title: 'Revoke Device',
                            description: `Revoke "${device.name}" (${device.overlay_ip})? It will lose VPN access immediately.`,
                            onConfirm: async () => {
                              setErr(null);
                              try {
                                await updateDevice(device.id, { state: 'revoked' });
                                setMsg(`Revoked device ${device.name}.`);
                              } catch (e: any) {
                                setErr(e?.message || 'Failed to revoke device.');
                              }
                            }
                          })}
                          className="px-2 py-1 rounded bg-amber-500/20 text-amber-400"
                        >
                          Revoke
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={async () => {
                          setErr(null);
                          try {
                            await apiFetch(`/admin/devices/${device.id}/push-ota`, { method: 'POST', body: JSON.stringify({ mandatory: true }) });
                            setMsg(`OTA update pushed to ${device.name}.`);
                          } catch (e: any) {
                            setErr(e?.message || 'Failed to push OTA update');
                          }
                        }}
                        className="px-2 py-1 rounded border border-sky-500/40 text-sky-400 flex items-center gap-1"
                        title="Push mandatory OTA agent update"
                      >
                        <RefreshCw className="w-3 h-3" /> OTA
                      </button>
                      <button
                        type="button"
                        aria-label={`Delete device ${device.name}`}
                        onClick={() => setConfirmState({
                          open: true,
                          title: 'Delete Device',
                          description: `Permanently remove "${device.name}" (${device.overlay_ip}) from this tenant?`,
                          onConfirm: async () => {
                            setErr(null);
                            try {
                              await apiFetch(`/tenants/${tenantId}/devices/${device.id}`, { method: 'DELETE' });
                              setMsg(`Deleted device ${device.name}.`);
                              await loadTenantData();
                            } catch (e: any) {
                              setErr(e?.message || 'Failed to delete device.');
                            }
                          }
                        })}
                        className="text-red-400"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {totalPages > 1 && (
              <div className="flex items-center justify-between text-xs pt-2">
                <span>Page {curPage} of {totalPages} ({filteredDevices.length} endpoints)</span>
                <div className="flex gap-2">
                  <button type="button" disabled={curPage <= 1} onClick={() => setDevPage(curPage - 1)} className="px-2.5 py-1 rounded border border-slate-500/30 disabled:opacity-40">Prev</button>
                  <button type="button" disabled={curPage >= totalPages} onClick={() => setDevPage(curPage + 1)} className="px-2.5 py-1 rounded border border-slate-500/30 disabled:opacity-40">Next</button>
                </div>
              </div>
            )}
          </div>
        </div>
        );
      })()}

      {tab === 'users' && (
        <div className="space-y-5">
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

          <div className="tb-glass rounded-2xl p-6 space-y-4">
            <VisualOrCodeEditor
              title="Custom RBAC Role Builder"
              description="Define fine-grained tenant roles using visual permission toggles, YAML, or JSON."
              value={customRoleDraft}
              onChange={(next) => setCustomRoleDraft(next)}
            >
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <input className="tb-input" placeholder="Role Name (e.g. Network Operator)" value={customRoleDraft.name} onChange={(e) => setCustomRoleDraft({ ...customRoleDraft, name: e.target.value })} />
                  <input className="tb-input" placeholder="Description" value={customRoleDraft.description} onChange={(e) => setCustomRoleDraft({ ...customRoleDraft, description: e.target.value })} />
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-2">
                  {TENANT_ROLE_PERMISSIONS.map((perm) => (
                    <label key={perm} className="flex items-center gap-1.5 p-2 rounded-lg border border-slate-500/20">
                      <input
                        type="checkbox"
                        checked={customRoleDraft.permissions.includes(perm)}
                        onChange={(e) => {
                          const nextPerms = e.target.checked
                            ? Array.from(new Set([...customRoleDraft.permissions, perm]))
                            : customRoleDraft.permissions.filter((p) => p !== perm);
                          setCustomRoleDraft({ ...customRoleDraft, permissions: nextPerms });
                        }}
                      />
                      <span className="font-mono text-[11px]">{perm}</span>
                    </label>
                  ))}
                </div>
              </div>
            </VisualOrCodeEditor>
            <button
              type="button"
              onClick={async () => {
                setErr(null);
                try {
                  await apiFetch(`/tenants/${tenantId}/roles`, { method: 'POST', body: JSON.stringify(customRoleDraft) });
                  setMsg(`Created custom role ${customRoleDraft.name}.`);
                  setCustomRoleDraft({ ...customRoleDraft, name: '', description: '' });
                  loadTenantData();
                } catch (e: any) {
                  setErr(e?.message || 'Failed to save custom role');
                }
              }}
              className="px-4 py-2 rounded-lg tb-btn-primary text-xs font-medium"
            >
              Save Custom Role
            </button>
            <div className="pt-2 border-t border-slate-500/20 space-y-1.5 text-xs">
              {roles.map((r) => (
                <div key={r.id} className="flex flex-wrap justify-between gap-2 p-2 rounded-lg border border-slate-500/20">
                  <span><strong>{r.name}</strong> {r.is_builtin ? '(Built-in)' : '(Custom)'} · {r.description}</span>
                  <span className="font-mono opacity-65">{(r.permissions || []).length} perms</span>
                </div>
              ))}
            </div>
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
                    <span>Download {k}</span> <Download className="w-3.5 h-3.5" />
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
                    <button
                      type="button"
                      onClick={() => setConfirmState({
                        open: true,
                        title: 'Revoke Enrollment Token',
                        description: `Revoke pre-keyed token "${token.label}"? Its download links will stop working immediately.`,
                        onConfirm: async () => {
                          setErr(null);
                          try {
                            await apiFetch(`/tenants/${tenantId}/enrollment-tokens/${token.id}`, { method: 'DELETE' });
                            setMsg(`Revoked token ${token.label}.`);
                            await loadTenantData();
                          } catch (e: any) {
                            setErr(e?.message || 'Failed to revoke token.');
                          }
                        }
                      })}
                      className="text-red-400 hover:underline"
                    >
                      Revoke
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'session' && (
        <div className="tb-glass rounded-2xl p-6 space-y-4">
          <VisualOrCodeEditor
            title="Endpoint Session Re-Authentication & Key Lifecycle Policy"
            value={tenant.session_policy}
            onChange={(next) => setTenant({ ...tenant, session_policy: next })}
          >
            <div className="space-y-4">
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
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-xs mb-1">Expiry Warning Threshold (minutes)</label>
                  <input
                    type="number"
                    className="tb-input"
                    value={Math.round((tenant.session_policy.warn_before_secs || 900) / 60)}
                    onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, warn_before_secs: Number(e.target.value) * 60 } })}
                  />
                </div>
                <div>
                  <label className="block text-xs mb-1">WireGuard Key Rotation (days, 0=off)</label>
                  <input
                    type="number"
                    min={0}
                    className="tb-input"
                    value={tenant.session_policy.wg_key_rotation_days ?? 0}
                    onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, wg_key_rotation_days: Number(e.target.value) } })}
                  />
                </div>
                <div>
                  <label className="block text-xs mb-1">Unassigned Slot Expiry (hours, 0=never)</label>
                  <input
                    type="number"
                    min={0}
                    className="tb-input"
                    value={tenant.session_policy.floating_device_expiry_hours ?? 0}
                    onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, floating_device_expiry_hours: Number(e.target.value) } })}
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
                <label className="flex items-center gap-2"><input type="checkbox" checked={tenant.session_policy.require_mfa} onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, require_mfa: e.target.checked } })} /> Require MFA</label>
                <label className="flex items-center gap-2"><input type="checkbox" checked={tenant.session_policy.require_passkey} onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, require_passkey: e.target.checked } })} /> Require Passkey</label>
                <label className="flex items-center gap-2"><input type="checkbox" checked={tenant.session_policy.require_oidc} onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, require_oidc: e.target.checked } })} /> Require OIDC SSO</label>
                <label className="flex items-center gap-2"><input type="checkbox" checked={tenant.session_policy.allow_local_auth} onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, allow_local_auth: e.target.checked } })} /> Allow Local Auth</label>
                <label className="flex items-center gap-2"><input type="checkbox" checked={tenant.session_policy.require_admin_device_approval} onChange={(e) => setTenant({ ...tenant, session_policy: { ...tenant.session_policy, require_admin_device_approval: e.target.checked } })} /> Require Device Approval</label>
              </div>
            </div>
          </VisualOrCodeEditor>
          <button onClick={() => saveTenant(tenant)} className="px-5 py-2 rounded-lg tb-btn-primary text-sm font-medium">Save Session Policy</button>
        </div>
      )}

      {tab === 'dns' && (
        <div className="tb-glass rounded-2xl p-6 space-y-5">
          <VisualOrCodeEditor
            title="Smart & Conditional DNS + Local Network Bypass"
            value={tenant.dns_policy}
            onChange={(next) => setTenant({ ...tenant, dns_policy: next })}
          >
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={tenant.dns_policy.use_vpn_dns} onChange={(e) => setTenant({ ...tenant, dns_policy: { ...tenant.dns_policy, use_vpn_dns: e.target.checked } })} />
                  Use VPN DNS on connected endpoints
                </label>
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={tenant.dns_policy.mesh_magic_dns} onChange={(e) => setTenant({ ...tenant, dns_policy: { ...tenant.dns_policy, mesh_magic_dns: e.target.checked } })} />
                  Enable Internal Mesh DNS
                </label>
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={tenant.dns_policy.kill_switch_enabled} onChange={(e) => setTenant({ ...tenant, dns_policy: { ...tenant.dns_policy, kill_switch_enabled: e.target.checked } })} />
                  Strict Kill Switch off trusted networks
                </label>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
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
                <div>
                  <label className="block text-xs mb-1">Mesh DNS Domain Suffix</label>
                  <input
                    className="tb-input font-mono"
                    value={tenant.dns_policy.mesh_domain_suffix}
                    onChange={(e) => setTenant({ ...tenant, dns_policy: { ...tenant.dns_policy, mesh_domain_suffix: e.target.value } })}
                  />
                </div>
              </div>

              <div className="pt-3 border-t border-slate-500/20 space-y-3">
                <div className="text-sm font-medium">Custom Private DNS Records (Split-Horizon)</div>
                <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
                  <input className="tb-input" placeholder="Hostname (db.corp.internal)" value={newDnsHostname} onChange={(e) => setNewDnsHostname(e.target.value)} />
                  <select className="tb-input" value={newDnsType} onChange={(e) => setNewDnsType(e.target.value as any)}>
                    <option value="A">A</option>
                    <option value="AAAA">AAAA</option>
                    <option value="CNAME">CNAME</option>
                  </select>
                  <input className="tb-input font-mono" placeholder="Target IP or Host" value={newDnsValue} onChange={(e) => setNewDnsValue(e.target.value)} />
                  <input type="number" min={5} className="tb-input" placeholder="TTL" value={newDnsTtl} onChange={(e) => setNewDnsTtl(Number(e.target.value))} />
                  <button
                    type="button"
                    onClick={() => {
                      if (!newDnsHostname.trim() || !newDnsValue.trim()) return;
                      const rec = {
                        id: randomId(),
                        hostname: newDnsHostname.trim(),
                        record_type: newDnsType,
                        value: newDnsValue.trim(),
                        ttl: Math.max(5, newDnsTtl)
                      };
                      setTenant({ ...tenant, dns_policy: { ...tenant.dns_policy, custom_records: [...(tenant.dns_policy.custom_records || []), rec] } });
                      setNewDnsHostname('');
                      setNewDnsValue('');
                    }}
                    className="px-3 py-2 rounded-lg border border-sky-500/40 text-xs font-medium"
                  >
                    Add Record
                  </button>
                </div>
                {(tenant.dns_policy.custom_records || []).map((rec) => (
                  <div key={rec.id} className="flex items-center justify-between text-xs p-2 rounded-lg border border-slate-500/20 font-mono">
                    <span>{rec.hostname} · {rec.record_type} → {rec.value} (TTL {rec.ttl}s)</span>
                    <button
                      type="button"
                      onClick={() => setTenant({ ...tenant, dns_policy: { ...tenant.dns_policy, custom_records: (tenant.dns_policy.custom_records || []).filter((x) => x.id !== rec.id) } })}
                      className="text-red-400 font-sans"
                    >
                      Remove
                    </button>
                  </div>
                ))}
              </div>

              <div className="pt-3 border-t border-slate-500/20 space-y-3">
                <div className="text-sm font-medium">Conditional Local Network / Adapter Rules</div>
                <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
                  <input className="tb-input" placeholder="Rule name" value={newRuleName} onChange={(e) => setNewRuleName(e.target.value)} />
                  <select className="tb-input" value={newRuleType} onChange={(e) => setNewRuleType(e.target.value as any)}>
                    <option value="local_subnet_cidr">Local Subnet CIDR</option>
                    <option value="adapter_name">Adapter Name</option>
                    <option value="adapter_type">Adapter Type</option>
                    <option value="dns_suffix">Local DNS Suffix</option>
                    <option value="default_gateway_mac_or_ip">Default Gateway</option>
                  </select>
                  <input className="tb-input" placeholder="Subnet CIDR, adapter, or domain" value={newRulePattern} onChange={(e) => setNewRulePattern(e.target.value)} />
                  <select className="tb-input" value={newRuleAction} onChange={(e) => setNewRuleAction(e.target.value as any)}>
                    <option value="bypass_vpn_dns">Bypass VPN DNS</option>
                    <option value="pause_tunnel">Auto-Pause Tunnel</option>
                    <option value="split_tunnel_local">Split-Tunnel Local</option>
                  </select>
                  <button
                    onClick={() => {
                      if (!newRuleName.trim() || !newRulePattern.trim()) return;
                      const rule = {
                        id: randomId(),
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
            </div>
          </VisualOrCodeEditor>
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
              ['self_service_password_reset', 'Self-Service Email Password Resets'],
              ['local_ipc_allowed', 'Allow Local IPC v1 (SyncCrest / local integrations when enabled globally)']
            ] as const).map(([key, label]) => (
              <label key={key} className="flex items-center gap-2.5 p-3 rounded-xl border border-slate-500/20 cursor-pointer">
                <input
                  type="checkbox"
                  checked={tenant.modules[key] ?? true}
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
                <button
                  type="button"
                  onClick={() => setConfirmState({
                    open: true,
                    title: 'Delete Resource',
                    description: `Remove private app resource "${r.name}" (${r.fqdn_pattern})?`,
                    onConfirm: async () => {
                      setErr(null);
                      try {
                        await apiFetch(`/tenants/${tenantId}/resources/${r.id}`, { method: 'DELETE' });
                        setMsg(`Deleted resource ${r.name}.`);
                        await loadTenantData();
                      } catch (e: any) {
                        setErr(e?.message || 'Failed to delete resource.');
                      }
                    }
                  })}
                  className="text-red-400"
                >
                  Delete
                </button>
              </div>
            ))}
          </div>

          <div className="tb-glass rounded-2xl p-6 space-y-4">
            <VisualOrCodeEditor
              title={`Zero-Trust ACL Rules (${acls.length}) & JIT Approval Queue (${jits.length})`}
              description="Define micro-segmentation allow/deny policies visually or via YAML/JSON."
              value={aclDraft}
              onChange={(next) => setAclDraft(next)}
            >
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                  <input type="number" className="tb-input" placeholder="Priority (e.g. 100)" value={aclDraft.priority} onChange={(e) => setAclDraft({ ...aclDraft, priority: Number(e.target.value) })} />
                  <select className="tb-input" value={aclDraft.action} onChange={(e) => setAclDraft({ ...aclDraft, action: e.target.value as 'allow' | 'deny' })}>
                    <option value="allow">ALLOW</option>
                    <option value="deny">DENY</option>
                  </select>
                  <input className="tb-input" placeholder="Protocols (tcp,udp)" value={aclDraft.protocols.join(',')} onChange={(e) => setAclDraft({ ...aclDraft, protocols: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) })} />
                  <input className="tb-input" placeholder="Ports (* or 443,5432)" value={aclDraft.ports.join(',')} onChange={(e) => setAclDraft({ ...aclDraft, ports: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) })} />
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="p-3 rounded-xl border border-slate-500/20 space-y-2">
                    <div className="font-semibold opacity-75">Source Selector</div>
                    <select className="tb-input" value={aclDraft.src_mode} onChange={(e) => setAclDraft({ ...aclDraft, src_mode: e.target.value as any })}>
                      <option value="all">All Endpoints</option>
                      <option value="tag">By Device Tag</option>
                      <option value="user_id">By User</option>
                      <option value="device_id">By Specific Device</option>
                    </select>
                    {aclDraft.src_mode === 'tag' && (
                      <input className="tb-input" placeholder="Tag (e.g. engineering)" value={aclDraft.src_value} onChange={(e) => setAclDraft({ ...aclDraft, src_value: e.target.value })} />
                    )}
                    {aclDraft.src_mode === 'user_id' && (
                      <select className="tb-input" value={aclDraft.src_value} onChange={(e) => setAclDraft({ ...aclDraft, src_value: e.target.value })}>
                        <option value="">Select user...</option>
                        {users.map((u) => <option key={u.user.id} value={u.user.id}>{u.user.email}</option>)}
                      </select>
                    )}
                    {aclDraft.src_mode === 'device_id' && (
                      <select className="tb-input" value={aclDraft.src_value} onChange={(e) => setAclDraft({ ...aclDraft, src_value: e.target.value })}>
                        <option value="">Select device...</option>
                        {devices.map((d) => <option key={d.device.id} value={d.device.id}>{d.device.name}</option>)}
                      </select>
                    )}
                  </div>
                  <div className="p-3 rounded-xl border border-slate-500/20 space-y-2">
                    <div className="font-semibold opacity-75">Destination Selector</div>
                    <select className="tb-input" value={aclDraft.dst_mode} onChange={(e) => setAclDraft({ ...aclDraft, dst_mode: e.target.value as any })}>
                      <option value="all">All Endpoints</option>
                      <option value="tag">By Device Tag</option>
                      <option value="user_id">By User</option>
                      <option value="device_id">By Specific Device</option>
                    </select>
                    {aclDraft.dst_mode === 'tag' && (
                      <input className="tb-input" placeholder="Tag (e.g. prod-db)" value={aclDraft.dst_value} onChange={(e) => setAclDraft({ ...aclDraft, dst_value: e.target.value })} />
                    )}
                    {aclDraft.dst_mode === 'user_id' && (
                      <select className="tb-input" value={aclDraft.dst_value} onChange={(e) => setAclDraft({ ...aclDraft, dst_value: e.target.value })}>
                        <option value="">Select user...</option>
                        {users.map((u) => <option key={u.user.id} value={u.user.id}>{u.user.email}</option>)}
                      </select>
                    )}
                    {aclDraft.dst_mode === 'device_id' && (
                      <select className="tb-input" value={aclDraft.dst_value} onChange={(e) => setAclDraft({ ...aclDraft, dst_value: e.target.value })}>
                        <option value="">Select device...</option>
                        {devices.map((d) => <option key={d.device.id} value={d.device.id}>{d.device.name}</option>)}
                      </select>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap gap-3 items-center">
                  <input className="tb-input flex-1" placeholder="Rule description" value={aclDraft.description} onChange={(e) => setAclDraft({ ...aclDraft, description: e.target.value })} />
                  <label className="flex items-center gap-1.5"><input type="checkbox" checked={aclDraft.enabled} onChange={(e) => setAclDraft({ ...aclDraft, enabled: e.target.checked })} /> Enabled</label>
                </div>
              </div>
            </VisualOrCodeEditor>
            <button
              type="button"
              onClick={async () => {
                await apiFetch(`/tenants/${tenantId}/acls`, {
                  method: 'POST',
                  body: JSON.stringify({
                    priority: aclDraft.priority,
                    action: aclDraft.action,
                    src_selector: selectorToObj(aclDraft.src_mode, aclDraft.src_value),
                    dst_selector: selectorToObj(aclDraft.dst_mode, aclDraft.dst_value),
                    protocols: aclDraft.protocols.length ? aclDraft.protocols : ['tcp', 'udp'],
                    ports: aclDraft.ports.length ? aclDraft.ports : ['*'],
                    enabled: aclDraft.enabled,
                    description: aclDraft.description || 'Zero-Trust rule'
                  })
                });
                setMsg('ACL rule saved and pushed to endpoints.');
                loadTenantData();
              }}
              className="px-4 py-2 rounded-lg tb-btn-primary text-xs font-medium"
            >
              Add ACL Rule
            </button>
            {acls.map((a) => (
              <div key={a.id} className="flex flex-wrap items-center justify-between gap-2 text-xs p-2.5 rounded border border-slate-500/20">
                <span>
                  <strong>[{a.priority}] {a.action.toUpperCase()}</strong> — {a.description} ·{' '}
                  <code className="font-mono">{JSON.stringify(a.src_selector)} → {JSON.stringify(a.dst_selector)}</code> ({(a.ports || ['*']).join(',')})
                </span>
                <button
                  type="button"
                  onClick={() => setConfirmState({
                    open: true,
                    title: 'Delete ACL Rule',
                    description: `Delete Zero-Trust ACL rule [${a.priority}] "${a.description}"?`,
                    onConfirm: async () => {
                      setErr(null);
                      try {
                        await apiFetch(`/tenants/${tenantId}/acls/${a.id}`, { method: 'DELETE' });
                        setMsg('ACL rule deleted.');
                        await loadTenantData();
                      } catch (e: any) {
                        setErr(e?.message || 'Failed to delete ACL rule.');
                      }
                    }
                  })}
                  className="text-red-400"
                >
                  Delete
                </button>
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

          <div className="tb-glass rounded-2xl p-6 space-y-4">
            <VisualOrCodeEditor
              title="Device Posture Compliance Policy"
              description="Enforce minimum OS/agent versions, encryption, firewall, MDM/domain join, and required security processes."
              value={tenant.posture_policy}
              onChange={(next) => setTenant({ ...tenant, posture_policy: next })}
            >
              <div className="space-y-4 text-xs">
                <div className="flex flex-wrap gap-4">
                  <label className="flex items-center gap-2 font-medium"><input type="checkbox" checked={tenant.posture_policy.enabled} onChange={(e) => setTenant({ ...tenant, posture_policy: { ...tenant.posture_policy, enabled: e.target.checked } })} /> Enable Device Posture Enforcement</label>
                  <label className="flex items-center gap-2"><input type="checkbox" checked={tenant.posture_policy.quarantine_on_failure} onChange={(e) => setTenant({ ...tenant, posture_policy: { ...tenant.posture_policy, quarantine_on_failure: e.target.checked } })} /> Quarantine Non-Compliant Endpoints</label>
                  <label className="flex items-center gap-2"><input type="checkbox" checked={tenant.posture_policy.require_disk_encryption} onChange={(e) => setTenant({ ...tenant, posture_policy: { ...tenant.posture_policy, require_disk_encryption: e.target.checked } })} /> Require Disk Encryption</label>
                  <label className="flex items-center gap-2"><input type="checkbox" checked={tenant.posture_policy.require_firewall_enabled} onChange={(e) => setTenant({ ...tenant, posture_policy: { ...tenant.posture_policy, require_firewall_enabled: e.target.checked } })} /> Require OS Firewall</label>
                  <label className="flex items-center gap-2"><input type="checkbox" checked={tenant.posture_policy.require_domain_or_mdm_join} onChange={(e) => setTenant({ ...tenant, posture_policy: { ...tenant.posture_policy, require_domain_or_mdm_join: e.target.checked } })} /> Require Domain / MDM Join</label>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                  <div>
                    <label className="block mb-1">Min Windows Build</label>
                    <input type="number" className="tb-input" placeholder="e.g. 22621" value={tenant.posture_policy.min_windows_build ?? ''} onChange={(e) => setTenant({ ...tenant, posture_policy: { ...tenant.posture_policy, min_windows_build: e.target.value ? Number(e.target.value) : null } })} />
                  </div>
                  <div>
                    <label className="block mb-1">Min macOS Version</label>
                    <input className="tb-input font-mono" placeholder="e.g. 14.0" value={tenant.posture_policy.min_macos_version ?? ''} onChange={(e) => setTenant({ ...tenant, posture_policy: { ...tenant.posture_policy, min_macos_version: e.target.value.trim() || null } })} />
                  </div>
                  <div>
                    <label className="block mb-1">Min Linux Kernel</label>
                    <input className="tb-input font-mono" placeholder="e.g. 6.1" value={tenant.posture_policy.min_linux_kernel ?? ''} onChange={(e) => setTenant({ ...tenant, posture_policy: { ...tenant.posture_policy, min_linux_kernel: e.target.value.trim() || null } })} />
                  </div>
                  <div>
                    <label className="block mb-1">Min Agent Version</label>
                    <input className="tb-input font-mono" placeholder="e.g. 0.2.0" value={tenant.posture_policy.min_agent_version ?? ''} onChange={(e) => setTenant({ ...tenant, posture_policy: { ...tenant.posture_policy, min_agent_version: e.target.value.trim() || null } })} />
                  </div>
                </div>
                <div>
                  <label className="block mb-1">Required Security Processes (comma-separated, e.g. falcon-sensor,defender)</label>
                  <input className="tb-input font-mono" value={(tenant.posture_policy.required_processes || []).join(', ')} onChange={(e) => setTenant({ ...tenant, posture_policy: { ...tenant.posture_policy, required_processes: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) } })} />
                </div>
              </div>
            </VisualOrCodeEditor>
            <button onClick={() => saveTenant(tenant)} className="px-5 py-2 rounded-lg tb-btn-primary text-sm font-medium">Save Posture Policy</button>
          </div>
        </div>
      )}

      {tab === 'audit' && (() => {
        const filteredAudits = audits.filter((a) => {
          const q = auditSearch.trim().toLowerCase();
          if (!q) return true;
          return `${a.action} ${a.actor_email || ''} ${a.target_type} ${a.target_id || ''}`.toLowerCase().includes(q);
        });
        const pageSize = 25;
        const totalPages = Math.max(1, Math.ceil(filteredAudits.length / pageSize));
        const curPage = Math.min(auditPage, totalPages);
        const pageRows = filteredAudits.slice((curPage - 1) * pageSize, curPage * pageSize);

        const exportTenantAudit = (fmt: 'csv' | 'json') => {
          const content = fmt === 'json'
            ? JSON.stringify(filteredAudits, null, 2)
            : ['seq,created_at,action,actor_email,target_type,target_id', ...filteredAudits.map((a) => [csvCell(a.seq), csvCell(a.created_at), csvCell(a.action), csvCell(a.actor_email || 'system'), csvCell(a.target_type), csvCell(a.target_id || '')].join(','))].join('\n');
          const blob = new Blob([content], { type: fmt === 'json' ? 'application/json' : 'text/csv' });
          const url = URL.createObjectURL(blob);
          const link = document.createElement('a');
          link.href = url;
          link.download = `turnbuckle-${tenant.slug}-audit.${fmt}`;
          link.click();
          URL.revokeObjectURL(url);
        };

        return (
          <div className="tb-glass rounded-2xl p-6 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="font-semibold">Tenant Tamper-Evident Audit Log</h3>
              <div className="flex gap-2">
                <button type="button" onClick={() => exportTenantAudit('csv')} className="px-2.5 py-1 rounded border border-slate-500/30 text-xs flex items-center gap-1"><Download className="w-3 h-3" /> CSV</button>
                <button type="button" onClick={() => exportTenantAudit('json')} className="px-2.5 py-1 rounded border border-slate-500/30 text-xs flex items-center gap-1"><Download className="w-3 h-3" /> JSON</button>
              </div>
            </div>
            <input className="tb-input text-xs" placeholder="Filter tenant audit events..." value={auditSearch} onChange={(e) => { setAuditSearch(e.target.value); setAuditPage(1); }} />
            {pageRows.map((a) => (
              <div key={a.id} className="text-xs p-2.5 rounded-lg border border-slate-500/20 flex flex-wrap justify-between gap-2">
                <span><strong>{a.action}</strong> · {a.actor_email || 'system'} → {a.target_type} ({a.target_id || '-'})</span>
                <span className="font-mono opacity-65">#{a.seq} · {a.created_at}</span>
              </div>
            ))}
            {totalPages > 1 && (
              <div className="flex items-center justify-between text-xs pt-2">
                <span>Page {curPage} of {totalPages} ({filteredAudits.length} events)</span>
                <div className="flex gap-2">
                  <button type="button" disabled={curPage <= 1} onClick={() => setAuditPage(curPage - 1)} className="px-2.5 py-1 rounded border border-slate-500/30 disabled:opacity-40">Prev</button>
                  <button type="button" disabled={curPage >= totalPages} onClick={() => setAuditPage(curPage + 1)} className="px-2.5 py-1 rounded border border-slate-500/30 disabled:opacity-40">Next</button>
                </div>
              </div>
            )}
          </div>
        );
      })()}

      <ModalDialog
        open={!!escapeModalDevice}
        title={`Configure Escape Subnet Routes — ${escapeModalDevice?.name || ''}`}
        description="Specify local LAN CIDRs advertised by this escape endpoint and its HA failover priority."
        onClose={() => setEscapeModalDevice(null)}
      >
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!escapeModalDevice) return;
            const routes = escapeRoutesInput.split(',').map((s) => s.trim()).filter(Boolean);
            await updateDevice(escapeModalDevice.id, {
              is_escape_endpoint: true,
              advertised_routes: routes,
              escape_priority: Number(escapePriorityInput) || 100
            });
            setEscapeModalDevice(null);
            setMsg('Escape endpoint routes updated.');
          }}
          className="space-y-3"
        >
          <div>
            <label className="block text-xs mb-1">Advertised Local CIDRs (comma-separated)</label>
            <input
              autoFocus
              className="tb-input font-mono text-xs"
              value={escapeRoutesInput}
              onChange={(e) => setEscapeRoutesInput(e.target.value)}
              placeholder="10.0.0.0/8, 192.168.10.0/24"
            />
          </div>
          <div>
            <label className="block text-xs mb-1">HA Failover Priority (lower = preferred)</label>
            <input
              type="number"
              className="tb-input text-xs"
              value={escapePriorityInput}
              onChange={(e) => setEscapePriorityInput(Number(e.target.value))}
            />
          </div>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setEscapeModalDevice(null)} className="px-3 py-1.5 rounded-lg border border-slate-500/30 text-xs">Cancel</button>
            <button type="submit" className="px-4 py-1.5 rounded-lg tb-btn-primary text-xs font-medium">Save Escape Config</button>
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
