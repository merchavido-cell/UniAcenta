function toBase64Url(str) {
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function decodePayloadBase64(str) {
  const normalized = str.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
  return JSON.parse(atob(padded));
}

async function signValue(payloadObj, secret) {
  const enc = new TextEncoder();
  const data = toBase64Url(JSON.stringify(payloadObj));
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

async function verifySignedState(state, secret) {
  if (!state) return false;
  const dotIdx = state.indexOf('.');
  if (dotIdx <= 0) return false;

  const data = state.slice(0, dotIdx);
  const sig = state.slice(dotIdx + 1);
  if (!data || !sig || sig.length % 2 !== 0) return false;

  try {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
      'raw',
      enc.encode(secret || 'default-secret'),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const sigBytes = new Uint8Array(
      sig.match(/.{1,2}/g).map((b) => parseInt(b, 16))
    );
    const valid = await crypto.subtle.verify(
      'HMAC',
      key,
      sigBytes,
      enc.encode(data)
    );
    if (!valid) return false;

    const payload = decodePayloadBase64(data);
    return typeof payload.exp === 'number' && payload.exp > Date.now();
  } catch {
    return false;
  }
}

export async function onRequestGet({ request, env }) {
  const url = new URL(request.url);
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  const oauthError = url.searchParams.get('error');
  const errorDesc = url.searchParams.get('error_description');

  if (oauthError) {
    return new Response(
      `Google OAuth error: ${oauthError}${errorDesc ? ` — ${errorDesc}` : ''}`,
      { status: 400 }
    );
  }

  if (!code) {
    return new Response('Missing authorization code', { status: 400 });
  }

  const cookieHeader = request.headers.get('Cookie') || '';
  const stateMatch = cookieHeader.match(/ua_oauth_state=([^;]+)/);
  const cookieState = stateMatch ? decodeURIComponent(stateMatch[1]) : '';

  if (state || cookieState) {
    const validSigned = await verifySignedState(state, env.SESSION_SECRET);
    const validCookie = Boolean(cookieState && state && cookieState === state);
    if (!validSigned && !validCookie) {
      return new Response('Invalid OAuth state', { status: 400 });
    }
  }

  const redirectUri =
    env.GOOGLE_REDIRECT_URI || `${url.origin}/api/auth/google/callback`;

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

  if (!tokenRes.ok) {
    const errText = await tokenRes.text();
    return new Response(`Token exchange failed: ${errText}`, { status: 500 });
  }

  const tokenData = await tokenRes.json();
  const accessToken = tokenData.access_token || '';
  const refreshToken = tokenData.refresh_token || '';

  let profile = { id: '', name: 'Google User', email: '', picture: '' };
  if (accessToken) {
    try {
      const userRes = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
        headers: { Authorization: `Bearer ${accessToken}` }
      });
      if (userRes.ok) {
        profile = await userRes.json();
      }
    } catch (_) {}
  }

  const userEmail = (profile.email || '').toLowerCase();
  const userObj = {
    id: profile.id || userEmail || crypto.randomUUID(),
    email: profile.email || '',
    name: profile.name || profile.email || 'Google User',
    picture: profile.picture || '',
    provider: 'google'
  };

  const sessionId = crypto.randomUUID();
  const sessionMaxAge = 30 * 24 * 60 * 60; // 30 days
  const signedSession = await signValue(
    {
      sid: sessionId,
      email: userObj.email,
      name: userObj.name,
      exp: Date.now() + sessionMaxAge * 1000
    },
    env.SESSION_SECRET
  );

  if (env.USERS_KV) {
    if (userEmail) {
      const userKey = `user:${userEmail}`;
      const existingRaw = await env.USERS_KV.get(userKey);
      const existing = existingRaw ? JSON.parse(existingRaw) : {};
      await env.USERS_KV.put(
        userKey,
        JSON.stringify({
          ...existing,
          ...userObj,
          googleAccessToken: accessToken || existing.googleAccessToken || '',
          googleRefreshToken: refreshToken || existing.googleRefreshToken || '',
          updatedAt: new Date().toISOString()
        })
      );
    }

    await env.USERS_KV.put(
      `session:${sessionId}`,
      JSON.stringify({
        user: userObj,
        googleAccessToken: accessToken,
        createdAt: new Date().toISOString()
      }),
      { expirationTtl: sessionMaxAge }
    );
  }

  const headers = new Headers();
  headers.append(
    'Set-Cookie',
    `ua_session=${encodeURIComponent(signedSession)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${sessionMaxAge}`
  );
  if (accessToken) {
    headers.append(
      'Set-Cookie',
      `google_access_token=${encodeURIComponent(accessToken)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3500`
    );
  }
  headers.append(
    'Set-Cookie',
    'ua_oauth_state=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0'
  );
  headers.set('Content-Type', 'text/html; charset=utf-8');

  const safeUser = JSON.stringify(userObj);

  return new Response(
    `<!doctype html><html><body><script>
      const payload = { type: 'UA_AUTH_OK', user: ${safeUser} };
      if (window.opener && !window.opener.closed) {
        window.opener.postMessage(payload, window.location.origin);
        window.close();
      } else {
        window.location.replace('/');
      }
    </script></body></html>`,
    { status: 200, headers }
  );
}
