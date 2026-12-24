function toBase64UrlUtf8(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function signSession(payload, secret) {
  const enc = new TextEncoder();
  const data = toBase64UrlUtf8(JSON.stringify(payload));
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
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

function readCookie(cookieHeader, name) {
  for (const part of (cookieHeader || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx !== -1 && part.slice(0, idx).trim() === name) {
      return part.slice(idx + 1).trim();
    }
  }
  return '';
}

async function isValidState(request, state, secret) {
  try {
    const saved = decodeURIComponent(readCookie(request.headers.get('Cookie'), 'ua_oauth_state'));
    if (!state || state !== saved) return false;

    const [payload, sig] = state.split('.');
    if (!payload || !/^[0-9a-f]{64}$/.test(sig || '')) return false;

    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
      'raw',
      enc.encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const sigBytes = new Uint8Array(sig.match(/.{2}/g).map((b) => parseInt(b, 16)));
    if (!(await crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(payload)))) return false;

    // the state payload holds only ASCII, so atob is enough
    const data = JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/')));
    return data.exp > Date.now();
  } catch {
    return false;
  }
}

export async function onRequestGet({ request, env }) {
  if (!env.SESSION_SECRET) {
    return Response.json({ error: 'Missing SESSION_SECRET' }, { status: 500 });
  }

  const url = new URL(request.url);
  if (!(await isValidState(request, url.searchParams.get('state'), env.SESSION_SECRET))) {
    return Response.json({ error: 'Invalid or expired state, please sign in again' }, { status: 400 });
  }

  const googleError = url.searchParams.get('error');
  if (googleError) {
    return Response.json({ error: `Google OAuth error: ${googleError}` }, { status: 400 });
  }

  const code = url.searchParams.get('code');
  if (!code) {
    return Response.json({ error: 'Missing code' }, { status: 400 });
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
  if (!userRes.ok || !profile.email) {
    return Response.json({ error: 'Userinfo failed', details: profile }, { status: 400 });
  }
  const email = profile.email.toLowerCase();
  const name = profile.name || email;

  const grantedScope = String(tokenJson.scope || '');
  const hasClassroomScope = grantedScope.includes('classroom.courses');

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

  if (env.USERS_KV && email) {
    const key = `user:${email}`;
    const existing = JSON.parse((await env.USERS_KV.get(key)) || '{}');
    existing.email = email;
    existing.name = name;
    existing.updatedAt = Date.now();
    if (hasClassroomScope) {
      existing.googleAccessToken = tokenJson.access_token;
      existing.googleScope = grantedScope;
    }
    await env.USERS_KV.put(key, JSON.stringify(existing));
  }

  if (hasClassroomScope) {
    headers.append(
      'Set-Cookie',
      `google_access_token=${encodeURIComponent(tokenJson.access_token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`
    );
  }

  const messagePayload = hasClassroomScope
    ? { type: 'UA_AUTH_OK', classroomConnected: true }
    : {
        type: 'UA_AUTH_MISSING_SCOPE',
        classroomConnected: false,
        grantedScope,
        reauthUrl: '/api/auth/google?mode=classroom'
      };

  const html = `<!doctype html><script>
    const payload = ${JSON.stringify(messagePayload)};
    if (window.opener && !window.opener.closed) {
      window.opener.postMessage(payload, ${JSON.stringify(url.origin)});
      window.close();
    } else {
      location.replace(payload.type === 'UA_AUTH_OK' ? '/' : '/?classroom=optional');
    }
  </script>`;

  return new Response(html, { status: 200, headers });
}
