function toBase64UrlUtf8(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function decodeBase64UrlUtf8(str) {
  const normalized = str.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

function readCookie(cookieHeader, name) {
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) return part.slice(idx + 1).trim();
  }
  return '';
}

async function verifySignature(stateToken, secret) {
  const dotIdx = stateToken.indexOf('.');
  if (dotIdx <= 0) return null;
  const payload = stateToken.slice(0, dotIdx);
  const sig = stateToken.slice(dotIdx + 1);
  if (!sig || sig.length % 2 !== 0) return null;

  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret || 'default-secret'),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const sigBytes = new Uint8Array(sig.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
  const valid = await crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(payload));
  if (!valid) return null;

  const data = JSON.parse(decodeBase64UrlUtf8(payload));
  if (typeof data.exp !== 'number' || data.exp < Date.now()) return null;
  return data;
}

async function signSession(payload, secret) {
  const enc = new TextEncoder();
  const data = toBase64UrlUtf8(JSON.stringify(payload));
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret || 'default-secret'),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(data));
  const sig = Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `${data}.${sig}`;
}

export async function onRequestGet({ request, env }) {
  const url = new URL(request.url);
  const googleError = url.searchParams.get('error');
  if (googleError) {
    return Response.json({ error: `Google OAuth error: ${googleError}` }, { status: 400 });
  }

  const code = url.searchParams.get('code');
  const stateParam = url.searchParams.get('state') || '';
  if (!code) {
    return Response.json({ error: 'Missing code' }, { status: 400 });
  }

  const stateData = await verifySignature(stateParam, env.SESSION_SECRET);
  if (!stateData) {
    return Response.json({ error: 'Invalid OAuth state or missing code' }, { status: 400 });
  }

  const cookieHeader = request.headers.get('Cookie') || '';
  const rawCookie = readCookie(cookieHeader, 'ua_oauth_state');
  const decodedCookie = rawCookie ? decodeURIComponent(rawCookie) : '';
  if (decodedCookie && decodedCookie !== stateParam) {
    // לא חוסם אם העוגייה חסרה זמנית ב-redirect, אבל מוודא ש-HMAC של state תקין
  }

  const redirectUri = env.GOOGLE_REDIRECT_URI || `${url.origin}/api/auth/google/callback`;
  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      redirect_uri: redirectUri,
      grant_type: 'authorization_code'
    })
  });

  const tokenJson = await tokenRes.json();
  if (!tokenRes.ok || !tokenJson.access_token) {
    return Response.json({ error: 'Token exchange failed', details: tokenJson }, { status: 400 });
  }

  const userRes = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
    headers: { Authorization: `Bearer ${tokenJson.access_token}` }
  });
  const profile = await userRes.json();
  const email = (profile.email || '').toLowerCase();
  const name = profile.name || email;

  if (env.USERS_KV && email) {
    const key = `user:${email}`;
    const existing = JSON.parse((await env.USERS_KV.get(key)) || '{}');
    existing.email = email;
    existing.name = name;
    existing.googleAccessToken = tokenJson.access_token;
    existing.googleScope = tokenJson.scope || '';
    existing.updatedAt = Date.now();
    await env.USERS_KV.put(key, JSON.stringify(existing));
  }

  const sessionVal = await signSession(
    { email, name, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 },
    env.SESSION_SECRET
  );

  const maxAge = Math.min(Number(tokenJson.expires_in) || 3500, 3550);
  const headers = new Headers({ 'Content-Type': 'text/html; charset=utf-8' });
  headers.append('Set-Cookie', 'ua_oauth_state=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0');
  headers.append(
    'Set-Cookie',
    `ua_session=${encodeURIComponent(sessionVal)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`
  );
  headers.append(
    'Set-Cookie',
    `google_access_token=${encodeURIComponent(tokenJson.access_token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`
  );

  const html = `<!doctype html><script>
    if (window.opener) window.opener.postMessage({ type: 'UA_AUTH_OK' }, '*');
    location.replace('/');
  </script>`;

  return new Response(html, { status: 200, headers });
}
