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

async function getList(token, path, key) {
  const res = await fetch(`https://classroom.googleapis.com/v1/${path}`, { headers: { Authorization: `Bearer ${token}` } });
  if (!res.ok) return null;
  return (await res.json())[key] || [];
}

const day = (d) => (d ? `${d.day}/${d.month}/${d.year}` : 'ללא תאריך');

async function buildStudyText(token, courses) {
  let missing = false;
  // at most 8 courses, to stay under the Workers subrequest limit
  const parts = await Promise.all(courses.slice(0, 8).map(async (c) => {
    const base = `courses/${c.id}`;
    const results = await Promise.all([
      getList(token, `${base}/courseWork?pageSize=20&orderBy=updateTime%20desc`, 'courseWork'),
      getList(token, `${base}/courseWork/-/studentSubmissions?userId=me&pageSize=100`, 'studentSubmissions'),
      getList(token, `${base}/announcements?pageSize=8`, 'announcements'),
      getList(token, `${base}/courseWorkMaterials?pageSize=10`, 'courseWorkMaterial')
    ]);
    if (results.includes(null)) missing = true;
    const [work, subs, news, materials] = results.map((r) => r || []);
    const lines = [`## ${c.name}`];
    for (const w of work) {
      const sub = subs.find((x) => x.courseWorkId === w.id);
      lines.push(`- מטלה: ${w.title} | להגשה: ${day(w.dueDate)} | מצב: ${sub?.state || '?'}${sub?.late ? ' (באיחור)' : ''}${sub?.assignedGrade != null ? ` | ציון: ${sub.assignedGrade}/${w.maxPoints}` : ''}`);
      if (w.description) lines.push(`  ${w.description.slice(0, 500)}`);
    }
    for (const n of news) lines.push(`- הודעה: ${(n.text || '').slice(0, 400)}`);
    for (const m of materials) lines.push(`- חומר: ${m.title} ${(m.description || '').slice(0, 300)}`);
    return lines.join('\n');
  }));
  return { rawText: parts.join('\n\n').slice(0, 30000), missing };
}

export async function onRequestPost({ request, env }) {
  const { provider } = await request.json().catch(() => ({}));
  if (provider && provider !== 'google') {
    return Response.json({ ok: false, error: 'אין עדיין חיבור אוטומטי לפלטפורמה הזו. אפשר להדביק את החומר ידנית.' });
  }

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

  const coursesRes = await fetch('https://classroom.googleapis.com/v1/courses?pageSize=50&courseStates=ACTIVE', {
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

  const { rawText, missing } = await buildStudyText(selectedToken, courses);

  return Response.json({
    ok: true,
    rawText,
    missingPermissions: missing,
    classroomConnected: true,
    coursesCount: courses.length,
    courses
  });
}
