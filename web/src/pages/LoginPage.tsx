import React, { useEffect, useState } from 'react';
import { KeyRound, Fingerprint, Download, Lock } from 'lucide-react';
import { apiFetch, runPasskeyLogin } from '../api';
import type { BrandingConfig } from '../types';

interface Props {
  branding: BrandingConfig;
  onSuccess: () => void;
  onGoDownloads: () => void;
}

export const LoginPage: React.FC<Props> = ({ branding, onSuccess, onGoDownloads }) => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [needTotp, setNeedTotp] = useState(false);
  const [oidcProviders, setOidcProviders] = useState<{ id: string; name: string }[]>([]);
  const [resetToken, setResetToken] = useState(() =>
    window.location.pathname.startsWith('/reset-password')
      ? new URLSearchParams(window.location.search).get('token')
      : null
  );
  const [resetMode, setResetMode] = useState(false);
  const [newPassword, setNewPassword] = useState('');
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const searchParams = new URLSearchParams(window.location.search);
  const deviceCode = searchParams.get('code');

  useEffect(() => {
    if (window.location.pathname.startsWith('/reset-password') && new URLSearchParams(window.location.search).has('token')) {
      window.history.replaceState({}, '', '/reset-password');
    }
    const oidcErr = new URLSearchParams(window.location.search).get('oidc_error');
    if (oidcErr) {
      setError(`Single Sign-On error: ${oidcErr}`);
    }
    apiFetch<{ oidc_providers: { id: string; name: string }[] }>('/auth/providers')
      .then((r) => setOidcProviders(r.oidc_providers || []))
      .catch(() => {});
  }, []);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch('/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email,
          password,
          totp_code: needTotp ? totpCode : undefined
        })
      });
      onSuccess();
    } catch (err: any) {
      if (err.message === 'totp_required') {
        setNeedTotp(true);
      } else {
        setError(err.message);
      }
    }
  }

  async function handlePasskey() {
    setError(null);
    if (!email) {
      setError('Enter your email address first to sign in with a Passkey or security key.');
      return;
    }
    try {
      await runPasskeyLogin(email);
      onSuccess();
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handlePasswordResetConfirm(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    try {
      await apiFetch('/auth/password-reset/confirm', {
        method: 'POST',
        body: JSON.stringify({ token: resetToken, new_password: newPassword })
      });
      window.history.replaceState({}, '', '/');
      setResetToken(null);
      setNewPassword('');
      setStatusMsg('Password updated. Sign in with your new password.');
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handlePasswordReset(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    try {
      const res = await apiFetch<{ message: string }>('/auth/password-reset/request', {
        method: 'POST',
        body: JSON.stringify({ email })
      });
      setStatusMsg(res.message);
    } catch (err: any) {
      setError(err.message);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center p-6">
      <div className="tb-glass rounded-2xl max-w-md w-full p-8 shadow-2xl">
        <div className="flex flex-col items-center text-center mb-6">
          <img src={branding.logo_url || '/branding/logo.png'} alt={branding.app_name} className="w-16 h-16 object-contain mb-3" />
          <h1 className="text-2xl font-bold">{branding.app_name}</h1>
          <p className="text-xs opacity-75 mt-1">{branding.tagline}</p>
        </div>

        {error && <div className="mb-4 p-3 rounded-lg bg-red-500/15 border border-red-500/40 text-red-400 text-xs">{error}</div>}
        {statusMsg && <div className="mb-4 p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-emerald-400 text-xs">{statusMsg}</div>}

        {resetToken ? (
          <form onSubmit={handlePasswordResetConfirm} className="space-y-4">
            <p className="text-sm opacity-80">Choose a new password for this account. Any active sessions will be signed out.</p>
            <div>
              <label htmlFor="reset-new-password" className="block text-xs font-medium mb-1">New Password</label>
              <input id="reset-new-password" className="tb-input" type="password" autoComplete="new-password" required minLength={8} value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
            </div>
            <button type="submit" className="w-full py-2.5 rounded-lg tb-btn-primary font-semibold text-sm">
              Update Password
            </button>
          </form>
        ) : !resetMode ? (
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label htmlFor="login-email" className="block text-xs font-medium mb-1">Email</label>
              <input id="login-email" className="tb-input" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
            </div>
            <div>
              <label htmlFor="login-password" className="block text-xs font-medium mb-1">Password</label>
              <input id="login-password" className="tb-input" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            {needTotp && (
              <div>
                <label htmlFor="login-totp" className="block text-xs font-medium mb-1">Verification Code (Authenticator or Recovery)</label>
                <input id="login-totp" className="tb-input" autoComplete="one-time-code" autoFocus value={totpCode} onChange={(e) => setTotpCode(e.target.value)} placeholder="6-digit code" />
              </div>
            )}
            <button type="submit" className="w-full py-2.5 rounded-lg tb-btn-primary font-semibold text-sm flex items-center justify-center gap-2">
              <Lock className="w-4 h-4" /> Sign In
            </button>
          </form>
        ) : (
          <form onSubmit={handlePasswordReset} className="space-y-4">
            <div>
              <label htmlFor="reset-email" className="block text-xs font-medium mb-1">Account Email</label>
              <input id="reset-email" className="tb-input" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
            </div>
            <button type="submit" className="w-full py-2.5 rounded-lg tb-btn-primary font-semibold text-sm">
              Send Reset Link
            </button>
          </form>
        )}

        {!resetToken && !resetMode && (
          <div className="mt-4 space-y-2">
            <button
              type="button"
              onClick={handlePasskey}
              className="w-full py-2 rounded-lg border border-slate-500/30 text-sm font-medium flex items-center justify-center gap-2 hover:bg-slate-500/10"
            >
              <Fingerprint className="w-4 h-4 text-sky-400" /> Sign In with Passkey / Hardware Key
            </button>

            {oidcProviders.map((p) => {
              const ssoHref = deviceCode
                ? `/api/auth/oidc/start?provider_id=${encodeURIComponent(p.id)}&device_user_code=${encodeURIComponent(deviceCode)}`
                : `/api/auth/oidc/start?provider_id=${encodeURIComponent(p.id)}`;
              return (
                <a
                  key={p.id}
                  href={ssoHref}
                  className="w-full py-2 rounded-lg border border-sky-500/35 text-sm font-medium flex items-center justify-center gap-2 hover:bg-sky-500/10"
                >
                  <KeyRound className="w-4 h-4 text-sky-400" /> Continue with {p.name}
                </a>
              );
            })}
          </div>
        )}

        <div className="mt-6 pt-4 border-t border-slate-500/20 flex items-center justify-between text-xs">
          <button
            type="button"
            onClick={() => {
              setError(null);
              setStatusMsg(null);
              if (resetToken) {
                setResetToken(null);
                setResetMode(false);
                window.history.replaceState({}, '', '/');
              } else {
                setResetMode(!resetMode);
              }
            }}
            className="opacity-75 hover:opacity-100 underline"
          >
            {resetToken || resetMode ? 'Back to Sign In' : 'Forgot password?'}
          </button>
          <button type="button" onClick={onGoDownloads} className="text-sky-600 dark:text-sky-400 hover:underline flex items-center gap-1 font-medium">
            <Download className="w-3.5 h-3.5" /> Download Client
          </button>
        </div>
      </div>
    </div>
  );
};
