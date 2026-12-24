async function hashPassword(password, salt) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: enc.encode(salt), iterations: 100000, hash: 'SHA-256' },
    key,
    256
  );
  return Array.from(new Uint8Array(bits)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function createSessionCookie(user, secret) {
  const payload = btoa(unescape(encodeURIComponent(JSON.stringify({
    email: user.email,
    name: user.name,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  }))));
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(secret || 'default-secret'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(payload));
  const sig = Array.from(new Uint8Array(sigBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
  return `ua_session=${payload}.${sig}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`;
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.USERS_KV) {
      return Response.json({ error: 'חסר חיבור USERS_KV בהגדרות Cloudflare' }, { status: 500 });
    }

    const { action, email, password, name } = await request.json();
    const cleanEmail = (email || '').trim().toLowerCase();

    if (action === 'logout') {
      return new Response(JSON.stringify({ ok: true }), {
        headers: {
          'Content-Type': 'application/json',
          'Set-Cookie': 'ua_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0'
        }
      });
    }

    if (!cleanEmail || !password || password.length < 6) {
      return Response.json({ error: 'נא להזין אימייל תקין וסיסמה באורך 6 תווים לפחות' }, { status: 400 });
    }

    const existingRaw = await env.USERS_KV.get(`user:${cleanEmail}`);

    if (action === 'register') {
      if (existingRaw) {
        return Response.json({ error: 'האימייל הזה כבר רשום במערכת' }, { status: 409 });
      }
      const salt = crypto.randomUUID();
      const passwordHash = await hashPassword(password, salt);
      const user = {
        email: cleanEmail,
        name: (name || cleanEmail.split('@')[0]).trim(),
        salt,
        passwordHash,
        createdAt: new Date().toISOString()
      };
      await env.USERS_KV.put(`user:${cleanEmail}`, JSON.stringify(user));

      const cookie = await createSessionCookie(user, env.SESSION_SECRET);
      return new Response(JSON.stringify({ ok: true, user: { email: user.email, name: user.name } }), {
        headers: { 'Content-Type': 'application/json', 'Set-Cookie': cookie }
      });
    }

    if (action === 'login') {
      if (!existingRaw) {
        return Response.json({ error: 'אימייל או סיסמה שגויים' }, { status: 401 });
      }
      const user = JSON.parse(existingRaw);
      const checkHash = await hashPassword(password, user.salt);
      if (checkHash !== user.passwordHash) {
        return Response.json({ error: 'אימייל או סיסמה שגויים' }, { status: 401 });
      }

      const cookie = await createSessionCookie(user, env.SESSION_SECRET);
      return new Response(JSON.stringify({ ok: true, user: { email: user.email, name: user.name } }), {
        headers: { 'Content-Type': 'application/json', 'Set-Cookie': cookie }
      });
    }

    return Response.json({ error: 'פעולה לא חוקית' }, { status: 400 });
  } catch (err) {
    return Response.json({ error: err.message || 'שגיאת שרת' }, { status: 500 });
  }
}
