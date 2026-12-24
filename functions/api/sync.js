function decodeBase64UrlUtf8(str) {
  const normalized = str.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

async function getSessionEmail(cookieHeader, env) {
  const match = cookieHeader.match(/ua_session=([^;]+)/);
  if (!match) return '';

  try {
    const rawCookie = decodeURIComponent(match[1]);
    const dotIdx = rawCookie.indexOf('.');
    if (dotIdx <= 0) return '';

    const payload = rawCookie.slice(0, dotIdx);
    const sig = rawCookie.slice(dotIdx + 1);
    if (!sig || sig.length % 2 !== 0) return '';

    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
      'raw',
      enc.encode(env.SESSION_SECRET || 'default-secret'),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const sigBytes = new Uint8Array(
      sig.match(/.{1,2}/g).map((byte) => parseInt(byte, 16))
    );
    const valid = await crypto.subtle.verify(
      'HMAC',
      key,
      sigBytes,
      enc.encode(payload)
    );
    if (!valid) return '';

    const data = JSON.parse(decodeBase64UrlUtf8(payload));
    if (typeof data.exp !== 'number' || data.exp < Date.now()) return '';
    return (data.email || '').toLowerCase();
  } catch {
    return '';
  }
}

export async function onRequestPost({ request, env }) {
  try {
    const { provider, name, url } = await request.json();
    const cookieHeader = request.headers.get('Cookie') || '';
    const googleTokenMatch = cookieHeader.match(/google_access_token=([^;]+)/);

    if (provider === 'google') {
      let token = googleTokenMatch ? decodeURIComponent(googleTokenMatch[1]) : '';
      const sessionEmail = env.USERS_KV ? await getSessionEmail(cookieHeader, env) : '';

      if (!token && env.USERS_KV && sessionEmail) {
        const rawUser = await env.USERS_KV.get(`user:${sessionEmail}`);
        if (rawUser) {
          const userRecord = JSON.parse(rawUser);
          token = userRecord.googleAccessToken || '';
        }
      }

      if (!token) {
        return Response.json(
          {
            ok: false,
            needsGoogleLink: true,
            error:
              'כדי למשוך קורסים מ-Google Classroom יש לחבר חשבון Google, או להדביק חומר לימוד ידנית למטה.'
          },
          { status: 401 }
        );
      }

      const coursesRes = await fetch(
        'https://classroom.googleapis.com/v1/courses?studentId=me&courseStates=ACTIVE',
        { headers: { Authorization: `Bearer ${token}` } }
      );

      if (!coursesRes.ok) {
        const googleErr = await coursesRes.text().catch(() => '');

        if (env.USERS_KV && sessionEmail) {
          const rawUser = await env.USERS_KV.get(`user:${sessionEmail}`);
          if (rawUser) {
            const userRecord = JSON.parse(rawUser);
            delete userRecord.googleAccessToken;
            await env.USERS_KV.put(`user:${sessionEmail}`, JSON.stringify(userRecord));
          }
        }

        const headers = new Headers({ 'Content-Type': 'application/json; charset=utf-8' });
        headers.append(
          'Set-Cookie',
          'google_access_token=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0'
        );

        return new Response(
          JSON.stringify({
            ok: false,
            needsGoogleLink: true,
            error: 'פג תוקף החיבור ל-Google Classroom, נא לחבר מחדש',
            googleStatus: coursesRes.status,
            googleDetails: googleErr.slice(0, 300)
          }),
          { status: 401, headers }
        );
      }

      const coursesData = await coursesRes.json();
      const courses = (coursesData.courses || []).map((c) => ({
        id: c.id,
        title: c.name,
        section: c.section || '',
        link: c.alternateLink
      }));

      return Response.json({
        ok: true,
        provider: 'Google Classroom',
        items: courses,
        rawText: courses.map((c) => `קורס: ${c.title} ${c.section}`).join('\n')
      });
    }

    return Response.json({
      ok: true,
      provider: name || provider,
      items: [],
      message: `הפלטפורמה ${name || provider} (${url || ''}) נבחרה. הדבק את הסילבוס או המטלות בתיבת הטקסט כדי להפעיל את העוזר.`
    });
  } catch (err) {
    return Response.json(
      { error: err.message || 'שגיאה במשיכת הנתונים' },
      { status: 500 }
    );
  }
}
