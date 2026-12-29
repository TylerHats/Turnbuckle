import React, { useEffect, useState } from 'react';
import { CheckCircle2, ShieldAlert } from 'lucide-react';
import { apiFetch } from '../api';
import type { TenantMembership } from '../types';

interface Props {
  memberships: TenantMembership[];
}

export const DeviceAuthPage: React.FC<Props> = ({ memberships }) => {
  const params = new URLSearchParams(window.location.search);
  const [code, setCode] = useState(params.get('code') || '');
  const [tenantId, setTenantId] = useState(memberships[0]?.tenant_id || '');
  const [done, setDone] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [devicePreview, setDevicePreview] = useState<string | null>(null);

  useEffect(() => {
    const trimmed = code.trim();
    if (trimmed.length < 9) {
      setDevicePreview(null);
      return;
    }
    let cancelled = false;
    apiFetch<{ device_name: string; os: string; arch: string; state: string }>(
      `/auth/device/lookup?user_code=${encodeURIComponent(trimmed)}`
    )
      .then((info) => {
        if (!cancelled) {
          setDevicePreview(`${info.device_name} · ${info.os}/${info.arch} · ${info.state}`);
        }
      })
      .catch(() => {
        if (!cancelled) setDevicePreview(null);
      });
    return () => {
      cancelled = true;
    };
  }, [code]);

  async function approve(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch('/auth/device/approve', {
        method: 'POST',
        body: JSON.stringify({ user_code: code.trim().toUpperCase(), tenant_id: tenantId || undefined })
      });
      setDone('Device approved! You can now return to the app or terminal.');
    } catch (err: any) {
      setError(err.message);
    }
  }

  return (
    <div className="max-w-lg mx-auto mt-12 tb-glass rounded-2xl p-8">
      <h2 className="text-xl font-bold mb-2">Approve Device Sign-In</h2>
      <p className="text-sm opacity-75 mb-6">
        Confirm the code shown in your app or terminal to activate VPN access for this device.
      </p>
      {error && (
        <div className="mb-4 p-3 rounded-lg bg-red-500/15 border border-red-500/40 text-red-400 text-sm flex items-center gap-2">
          <ShieldAlert className="w-4 h-4" /> {error}
        </div>
      )}
      {done ? (
        <div className="p-4 rounded-xl bg-emerald-500/15 border border-emerald-500/40 text-emerald-400 text-sm flex items-center gap-2">
          <CheckCircle2 className="w-5 h-5 shrink-0" /> {done}
        </div>
      ) : (
        <form onSubmit={approve} className="space-y-4">
          <div>
            <label className="block text-xs font-medium mb-1">Device Verification Code</label>
            <input className="tb-input font-mono uppercase" required value={code} onChange={(e) => setCode(e.target.value.toUpperCase())} placeholder="XXXX-XXXX" />
            {devicePreview && (
              <p className="text-xs mt-2 opacity-80">This code belongs to {devicePreview}. Approve it only if that matches the device in front of you.</p>
            )}
          </div>
          {memberships.length > 0 && (
            <div>
              <label className="block text-xs font-medium mb-1">Tenant Workspace</label>
              <select className="tb-input" value={tenantId} onChange={(e) => setTenantId(e.target.value)}>
                {memberships.map((m) => (
                  <option key={m.tenant_id} value={m.tenant_id}>
                    {m.tenant_name} ({m.role_name})
                  </option>
                ))}
              </select>
            </div>
          )}
          <button type="submit" className="w-full py-2.5 rounded-lg tb-btn-primary font-semibold text-sm">
            Approve Device
          </button>
        </form>
      )}
    </div>
  );
};
