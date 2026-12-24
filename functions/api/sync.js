function readCookie(cookieHeader, name) {
  const parts = (cookieHeader || '').split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return '';
}

function decodeBase64UrlUtf8(str) {
  const normalized = str.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

async function getSessionEmail(request, env) {
  const cookieHeader = request.headers.get('Cookie') || '';
  const sessionCookie = readCookie(cookieHeader, 'ua_session');
  if (!env.SESSION_SECRET || !sessionCookie || !sessionCookie.includes('.')) return '';
  const [payload, sig] = sessionCookie.split('.');
  if (!payload || !sig || sig.length % 2 !== 0) return '';

  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(env.SESSION_SECRET),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const sigBytes = new Uint8Array(sig.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
  const valid = await crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(payload));
  if (!valid) return '';

  try {
    const data = JSON.parse(decodeBase64UrlUtf8(payload));
    if (!data.exp || data.exp < Date.now()) return '';
    return (data.email || '').toLowerCase();
  } catch {
    return '';
  }
}

async function getTokenScopes(token) {
  if (!token) return [];
  try {
    const res = await fetch(`https://oauth2.googleapis.com/tokeninfo?access_token=${encodeURIComponent(token)}`);
    if (!res.ok) return [];
    const data = await res.json();
    return (data.scope || '').split(/\s+/).filter(Boolean);
  } catch {
    return [];
  }
}

export async function onRequestPost({ request, env }) {
  const cookieHeader = request.headers.get('Cookie') || '';
  const cookieToken = readCookie(cookieHeader, 'google_access_token');
  const email = await getSessionEmail(request, env);

  let kvUser = null;
  let kvToken = '';
  if (env.USERS_KV && email) {
    kvUser = JSON.parse((await env.USERS_KV.get(`user:${email}`)) || 'null');
    kvToken = kvUser?.googleAccessToken || '';
  }

  const candidates = [kvToken, cookieToken].filter((t, i, arr) => t && arr.indexOf(t) === i);
  let selectedToken = '';
  let grantedScopes = [];

  for (const token of candidates) {
    const scopes = await getTokenScopes(token);
    if (scopes.some((s) => s.includes('classroom.courses'))) {
      selectedToken = token;
      grantedScopes = scopes;
      break;
    }
    if (!grantedScopes.length) grantedScopes = scopes;
  }

  if (!selectedToken) {
    return Response.json(
      {
        ok: false,
        optional: true,
        needsGoogleLink: true,
        classroomConnected: false,
        error: 'Google Classroom לא מחובר כרגע — אפשר להמשיך לעבודה ידנית או לחבר פלטפורמה אחרת',
        grantedScopes,
        reauthUrl: '/api/auth/google?mode=classroom'
      },
      { status: 200 }
    );
  }

  const coursesRes = await fetch('https://classroom.googleapis.com/v1/courses?pageSize=50', {
    headers: { Authorization: `Bearer ${selectedToken}` }
  });
  const coursesJson = await coursesRes.json();

  if (!coursesRes.ok) {
    return Response.json(
      {
        ok: false,
        optional: true,
        needsGoogleLink: coursesRes.status === 401 || coursesRes.status === 403,
        classroomConnected: false,
        error: 'שגיאה במשיכת קורסים מ-Google Classroom',
        googleStatus: coursesRes.status,
        googleError: coursesJson.error,
        grantedScopes,
        reauthUrl: '/api/auth/google?mode=classroom'
      },
      { status: 200 }
    );
  }

  const courses = coursesJson.courses || [];
  if (env.USERS_KV && email) {
    await env.USERS_KV.put(
      `user:${email}`,
      JSON.stringify({
        ...(kvUser || { email }),
        googleAccessToken: selectedToken,
        googleScope: grantedScopes.join(' '),
        lastCoursesSync: Date.now()
      })
    );
  }

  return Response.json({
    ok: true,
    classroomConnected: true,
    coursesCount: courses.length,
    courses
  });
}
