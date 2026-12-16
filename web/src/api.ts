import type { BrandingConfig } from './types';

export class ApiError extends Error {
  status: number;
  code?: string;
  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

export async function apiFetch<T = unknown>(
  path: string,
  init: RequestInit = {}
): Promise<T> {
  const headers = new Headers(init.headers);
  if (!(init.body instanceof FormData) && init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const resp = await fetch(`/api${path}`, {
    ...init,
    headers,
    credentials: 'include'
  });
  const text = await resp.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!resp.ok) {
    const errObj = data as { error?: string; message?: string } | null;
    throw new ApiError(errObj?.message || errObj?.error || `HTTP ${resp.status}`, resp.status, errObj?.error);
  }
  return data as T;
}

export function applyBrandingToDocument(b: BrandingConfig): void {
  const root = document.documentElement;
  root.style.setProperty('--tb-primary', b.primary_color || '#2563EB');
  root.style.setProperty('--tb-accent', b.accent_color || '#0EA5E9');
  root.style.setProperty('--tb-secondary', b.secondary_color || '#2DD4BF');
  document.title = `${b.app_name} — Enterprise WireGuard VPN`;

  const applyTheme = (mode: 'light' | 'dark') => {
    if (mode === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  };

  if (b.theme_mode === 'dark') {
    applyTheme('dark');
  } else if (b.theme_mode === 'light') {
    applyTheme('light');
  } else {
    const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
    applyTheme(prefersDark ? 'dark' : 'light');
  }
}

function b64UrlToUint8(b64u: string): Uint8Array {
  const pad = '='.repeat((4 - (b64u.length % 4)) % 4);
  const b64 = (b64u + pad).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(b64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function bufToB64Url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export async function runPasskeyRegister(label: string): Promise<void> {
  const begin = await apiFetch<{ challenge_id: string; options: { publicKey: any } }>(
    '/auth/passkey/register/begin',
    { method: 'POST', body: JSON.stringify({ label }) }
  );
  const pk = begin.options.publicKey;
  pk.challenge = b64UrlToUint8(pk.challenge);
  pk.user.id = b64UrlToUint8(pk.user.id);
  if (pk.excludeCredentials) {
    pk.excludeCredentials = pk.excludeCredentials.map((c: any) => ({
      ...c,
      id: b64UrlToUint8(c.id)
    }));
  }
  const cred = (await navigator.credentials.create({ publicKey: pk })) as PublicKeyCredential;
  const resp = cred.response as AuthenticatorAttestationResponse;
  const payload = {
    challenge_id: begin.challenge_id,
    credential: {
      id: cred.id,
      rawId: bufToB64Url(cred.rawId),
      type: cred.type,
      response: {
        attestationObject: bufToB64Url(resp.attestationObject),
        clientDataJSON: bufToB64Url(resp.clientDataJSON)
      }
    }
  };
  await apiFetch('/auth/passkey/register/finish', {
    method: 'POST',
    body: JSON.stringify(payload)
  });
}

export async function runPasskeyLogin(email: string): Promise<void> {
  const begin = await apiFetch<{ challenge_id: string; options: { publicKey: any } }>(
    '/auth/passkey/login/begin',
    { method: 'POST', body: JSON.stringify({ email }) }
  );
  const pk = begin.options.publicKey;
  pk.challenge = b64UrlToUint8(pk.challenge);
  if (pk.allowCredentials) {
    pk.allowCredentials = pk.allowCredentials.map((c: any) => ({
      ...c,
      id: b64UrlToUint8(c.id)
    }));
  }
  const cred = (await navigator.credentials.get({ publicKey: pk })) as PublicKeyCredential;
  const resp = cred.response as AuthenticatorAssertionResponse;
  const payload = {
    challenge_id: begin.challenge_id,
    credential: {
      id: cred.id,
      rawId: bufToB64Url(cred.rawId),
      type: cred.type,
      response: {
        authenticatorData: bufToB64Url(resp.authenticatorData),
        clientDataJSON: bufToB64Url(resp.clientDataJSON),
        signature: bufToB64Url(resp.signature),
        userHandle: resp.userHandle ? bufToB64Url(resp.userHandle) : null
      }
    }
  };
  await apiFetch('/auth/passkey/login/finish', {
    method: 'POST',
    body: JSON.stringify(payload)
  });
}

export async function solveAltchaPow(challenge: {
  algorithm: string;
  challenge: string;
  salt: string;
  maxnumber: number;
  signature: string;
}): Promise<{
  algorithm: string;
  challenge: string;
  number: number;
  salt: string;
  signature: string;
}> {
  const enc = new TextEncoder();
  for (let n = 0; n <= challenge.maxnumber; n++) {
    const buf = await crypto.subtle.digest('SHA-256', enc.encode(`${challenge.salt}${n}`));
    const hex = Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    if (hex === challenge.challenge) {
      return {
        algorithm: challenge.algorithm,
        challenge: challenge.challenge,
        number: n,
        salt: challenge.salt,
        signature: challenge.signature
      };
    }
  }
  throw new Error('Could not solve PoW challenge within maxnumber');
}
