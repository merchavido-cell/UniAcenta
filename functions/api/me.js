function decodeBase64UrlUtf8(str) {
  const normalized = str.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

export async function onRequestGet({ request, env }) {
  const cookieHeader = request.headers.get('Cookie') || '';
  const match = cookieHeader.match(/ua_session=([^;]+)/);
  if (!match) return Response.json({ authenticated: false });

  try {
    const rawCookie = decodeURIComponent(match[1]);
    const dotIdx = rawCookie.indexOf('.');
    if (dotIdx <= 0) return Response.json({ authenticated: false });

    const payload = rawCookie.slice(0, dotIdx);
    const sig = rawCookie.slice(dotIdx + 1);
    if (!sig || sig.length % 2 !== 0) return Response.json({ authenticated: false });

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
    const valid = await crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(payload));
    if (!valid) return Response.json({ authenticated: false });

    const data = JSON.parse(decodeBase64UrlUtf8(payload));
    if (typeof data.exp !== 'number' || data.exp < Date.now()) {
      return Response.json({ authenticated: false });
    }

    return Response.json({
      authenticated: true,
      user: { email: data.email, name: data.name }
    });
  } catch {
    return Response.json({ authenticated: false });
  }
}
