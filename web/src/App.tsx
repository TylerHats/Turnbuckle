import React, { Suspense, lazy, useEffect, useState } from 'react';
import { LogOut, Download, UserCheck, Building, Settings } from 'lucide-react';
import { apiFetch, applyBrandingToDocument } from './api';
import type { BrandingConfig, TenantMembership, UserRecord } from './types';
import { LoginPage } from './pages/LoginPage';

const OobeWizard = lazy(() =>
  import('./pages/OobeWizard').then((m) => ({ default: m.OobeWizard }))
);
const PublicDownloadPage = lazy(() =>
  import('./pages/PublicDownloadPage').then((m) => ({ default: m.PublicDownloadPage }))
);
const DeviceAuthPage = lazy(() =>
  import('./pages/DeviceAuthPage').then((m) => ({ default: m.DeviceAuthPage }))
);
const SelfServicePage = lazy(() =>
  import('./pages/SelfServicePage').then((m) => ({ default: m.SelfServicePage }))
);
const TenantConsole = lazy(() =>
  import('./pages/TenantConsole').then((m) => ({ default: m.TenantConsole }))
);
const SystemAdmin = lazy(() =>
  import('./pages/SystemAdmin').then((m) => ({ default: m.SystemAdmin }))
);

export const App: React.FC = () => {
  const [branding, setBranding] = useState<BrandingConfig>({
    app_name: 'Turnbuckle',
    tagline: 'Multi-Tenant Enterprise WireGuard VPN & Zero-Trust Access',
    primary_color: '#2563EB',
    accent_color: '#0EA5E9',
    secondary_color: '#2DD4BF',
    theme_mode: 'system',
    logo_url: '/branding/logo.png',
    tray_light_url: '/branding/tray-light.png',
    tray_dark_url: '/branding/tray-dark.png',
    favicon_url: '/branding/favicon.ico',
    revision: 1
  });
  const [oobeCompleted, setOobeCompleted] = useState<boolean | null>(null);
  const [user, setUser] = useState<UserRecord | null>(null);
  const [memberships, setMemberships] = useState<TenantMembership[]>([]);
  const [passkeys, setPasskeys] = useState<any[]>([]);
  const [view, setView] = useState<'self' | 'tenant' | 'admin' | 'downloads' | 'device-auth'>('self');
  const [activeTenantId, setActiveTenantId] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [initError, setInitError] = useState<string | null>(null);
  const brandingRef = React.useRef(branding);
  brandingRef.current = branding;

  const path = window.location.pathname;
  const prekeyedMatch = path.match(/^\/download\/t\/([^/]+)/);
  const [resetFlowActive, setResetFlowActive] = useState(
    () => path.startsWith('/reset-password') && new URLSearchParams(window.location.search).has('token')
  );
  const canViewTenantConsole = Boolean(
    user &&
      activeTenantId &&
      (user.is_global_admin ||
        memberships.find((m) => m.tenant_id === activeTenantId)?.permissions.includes('tenant_settings_read'))
  );

  async function refreshSessionAndHealth() {
    setLoading(true);
    setInitError(null);
    try {
      const [h, b] = await Promise.all([
        apiFetch<{ oobe_completed: boolean }>('/health'),
        apiFetch<BrandingConfig>('/branding/public')
      ]);
      setOobeCompleted(h.oobe_completed);
      setBranding(b);
      applyBrandingToDocument(b);

      if (h.oobe_completed) {
        if (path.startsWith('/download')) {
          setUser(null);
          setView('downloads');
        } else {
          try {
            const me = await apiFetch<{ user: UserRecord; memberships: TenantMembership[]; passkeys: any[] }>('/auth/me');
            setUser(me.user);
            setMemberships(me.memberships);
            setPasskeys(me.passkeys || []);
            const stillValid = me.memberships.some((m) => m.tenant_id === activeTenantId);
            if ((!activeTenantId || !stillValid) && me.memberships.length > 0) {
              setActiveTenantId(me.memberships[0].tenant_id);
            } else if (me.memberships.length === 0) {
              setActiveTenantId('');
            }
            if (path.startsWith('/device-auth')) setView('device-auth');
          } catch {
            setUser(null);
          }
        }
      }
    } catch (e: any) {
      setInitError(e?.message || 'Unable to connect to Turnbuckle server.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refreshSessionAndHealth();
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const listener = () => applyBrandingToDocument(brandingRef.current);
    mq.addEventListener('change', listener);
    return () => mq.removeEventListener('change', listener);
  }, []);

  if (initError) {
    return (
      <div className="min-h-screen flex items-center justify-center p-6">
        <div className="max-w-md w-full tb-glass rounded-2xl p-6 space-y-3 text-center">
          <div className="text-base font-semibold text-red-600 dark:text-red-400">Connection Error</div>
          <div className="text-xs opacity-75">{initError}</div>
          <button
            type="button"
            onClick={refreshSessionAndHealth}
            className="px-4 py-2 rounded-lg tb-btn-primary text-xs font-semibold"
          >
            Retry
          </button>
        </div>
      </div>
    );
  }

  if (loading || oobeCompleted === null) {
    return <div className="min-h-screen flex items-center justify-center text-sm opacity-75">Loading {branding.app_name}...</div>;
  }

  const pageFallback = (
    <div className="min-h-screen flex items-center justify-center text-sm opacity-75">
      Loading {branding.app_name}...
    </div>
  );

  if (!oobeCompleted) {
    return (
      <Suspense fallback={pageFallback}>
        <OobeWizard branding={branding} onComplete={refreshSessionAndHealth} />
      </Suspense>
    );
  }

  if (prekeyedMatch) {
    return (
      <Suspense fallback={pageFallback}>
        <PublicDownloadPage prekeyedToken={prekeyedMatch[1]} />
      </Suspense>
    );
  }

  if (view === 'downloads' || (!user && path.startsWith('/download'))) {
    return (
      <Suspense fallback={pageFallback}>
        <PublicDownloadPage
          backLabel={user ? 'Back to Portal' : 'Sign In'}
          onBackToLogin={() => {
            window.history.pushState({}, '', '/');
            setView('self');
          }}
        />
      </Suspense>
    );
  }

  if (resetFlowActive) {
    return (
      <LoginPage
        branding={branding}
        onSuccess={() => {
          setResetFlowActive(false);
          refreshSessionAndHealth();
        }}
        onGoDownloads={() => setView('downloads')}
      />
    );
  }

  if (!user) {
    return (
      <LoginPage
        branding={branding}
        onSuccess={refreshSessionAndHealth}
        onGoDownloads={() => setView('downloads')}
      />
    );
  }

  return (
    <div className="min-h-screen flex flex-col">
      <header className="tb-glass sticky top-0 z-20 px-6 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <img src={`${branding.logo_url}?rev=${branding.revision}`} alt="Logo" className="w-8 h-8 object-contain" />
          <span className="font-bold text-lg tracking-tight">{branding.app_name}</span>
          {memberships.length > 0 && (
            <select
              aria-label="Active tenant workspace"
              className="tb-input text-xs py-1 max-w-[180px]"
              value={activeTenantId}
              onChange={(e) => {
                const nextId = e.target.value;
                setActiveTenantId(nextId);
                const nextCanView =
                  user.is_global_admin ||
                  memberships.find((m) => m.tenant_id === nextId)?.permissions.includes('tenant_settings_read');
                if (view === 'tenant' && !nextCanView) {
                  setView('self');
                }
              }}
            >
              {memberships.map((m) => (
                <option key={m.tenant_id} value={m.tenant_id}>{m.tenant_name}</option>
              ))}
            </select>
          )}
        </div>

        <nav className="flex flex-wrap items-center gap-1.5">
          <button type="button" onClick={() => setView('self')} className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 ${view === 'self' ? 'tb-btn-primary' : 'hover:bg-slate-500/10'}`}>
            <UserCheck className="w-3.5 h-3.5" /> Self-Service
          </button>
          {activeTenantId && (user.is_global_admin || memberships.find((m) => m.tenant_id === activeTenantId)?.permissions.includes('tenant_settings_read')) && (
            <button type="button" onClick={() => setView('tenant')} className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 ${view === 'tenant' ? 'tb-btn-primary' : 'hover:bg-slate-500/10'}`}>
              <Building className="w-3.5 h-3.5" /> Tenant Console
            </button>
          )}
          {user.is_global_admin && (
            <button type="button" onClick={() => setView('admin')} className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 ${view === 'admin' ? 'tb-btn-primary' : 'hover:bg-slate-500/10'}`}>
              <Settings className="w-3.5 h-3.5" /> System Admin
            </button>
          )}
          <button type="button" onClick={() => setView('downloads')} className="px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 hover:bg-slate-500/10">
            <Download className="w-3.5 h-3.5" /> Downloads
          </button>
          <button
            type="button"
            onClick={async () => {
              try {
                await apiFetch('/auth/logout', { method: 'POST' });
              } finally {
                setUser(null);
                setMemberships([]);
                setPasskeys([]);
                setActiveTenantId('');
                setView('self');
              }
            }}
            className="px-3 py-1.5 rounded-lg text-xs font-medium text-red-600 dark:text-red-400 hover:bg-red-500/10 flex items-center gap-1"
          >
            <LogOut className="w-3.5 h-3.5" /> Sign Out
          </button>
        </nav>
      </header>

      <main className="max-w-7xl w-full mx-auto p-6 flex-1">
        <Suspense fallback={<div className="py-12 text-center text-sm opacity-75">Loading view...</div>}>
          {view === 'device-auth' && <DeviceAuthPage memberships={memberships} />}
          {view === 'self' && <SelfServicePage user={user} memberships={memberships} passkeys={passkeys} onRefreshMe={refreshSessionAndHealth} />}
          {view === 'tenant' && canViewTenantConsole && (
            <TenantConsole key={activeTenantId} tenantId={activeTenantId} />
          )}
          {view === 'admin' && user.is_global_admin && (
            <SystemAdmin
              onBrandingChanged={(b) => {
                setBranding(b);
                applyBrandingToDocument(b);
              }}
              onTenantsChanged={refreshSessionAndHealth}
            />
          )}
        </Suspense>
      </main>
    </div>
  );
};

export default App;
