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
    const textMsg = typeof data === 'string' && data.trim() ? data.trim() : undefined;
    throw new ApiError(errObj?.message || errObj?.error || textMsg || `HTTP ${resp.status}`, resp.status, errObj?.error);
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

export function csvCell(value: unknown): string {
  const raw = String(value ?? '');
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function randomId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `id-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

export async function runPasskeyRegister(label: string): Promise<void> {
  if (typeof navigator === 'undefined' || !navigator.credentials) {
    throw new Error('Passkeys require a modern browser in a secure context (HTTPS or localhost).');
  }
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
  const cred = (await navigator.credentials.create({ publicKey: pk })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error('Passkey registration was cancelled or is not supported by this browser.');
  }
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
  if (typeof navigator === 'undefined' || !navigator.credentials) {
    throw new Error('Passkeys require a modern browser in a secure context (HTTPS or localhost).');
  }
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
  const cred = (await navigator.credentials.get({ publicKey: pk })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error('Passkey sign-in was cancelled or is not supported by this browser.');
  }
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

function sha256HexPure(bytes: Uint8Array): string {
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  const len = bytes.length;
  const bitLen = len * 8;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[len] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const W = new Uint32Array(64);
  for (let i = 0; i < paddedLen; i += 64) {
    for (let t = 0; t < 16; t++) W[t] = view.getUint32(i + t * 4, false);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(W[t - 15], 7) ^ rotr(W[t - 15], 18) ^ (W[t - 15] >>> 3);
      const s1 = rotr(W[t - 2], 17) ^ rotr(W[t - 2], 19) ^ (W[t - 2] >>> 10);
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let t = 0; t < 64; t++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[t] + W[t]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((x) => x.toString(16).padStart(8, '0')).join('');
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
  const hasSubtle = typeof crypto !== 'undefined' && Boolean(crypto.subtle);
  for (let n = 0; n <= challenge.maxnumber; n++) {
    if (n > 0 && n % 2000 === 0) {
      await new Promise((r) => setTimeout(r, 0));
    }
    const input = enc.encode(`${challenge.salt}${n}`);
    let hex: string;
    if (hasSubtle) {
      const buf = await crypto.subtle.digest('SHA-256', input);
      hex = Array.from(new Uint8Array(buf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    } else {
      hex = sha256HexPure(input);
    }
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
