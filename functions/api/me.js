export async function onRequestGet({ request, env }) {
  const cookieHeader = request.headers.get('Cookie') || '';
  const match = cookieHeader.match(/ua_session=([^;]+)/);
  if (!match) return Response.json({ authenticated: false });

  try {
    const [payload, sig] = match[1].split('.');
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey('raw', enc.encode(env.SESSION_SECRET || 'default-secret'), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    const sigBytes = new Uint8Array(sig.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
    const valid = await crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(payload));
    if (!valid) return Response.json({ authenticated: false });

    const data = JSON.parse(decodeURIComponent(escape(atob(payload))));
    if (data.exp < Date.now()) return Response.json({ authenticated: false });

    return Response.json({ authenticated: true, user: { email: data.email, name: data.name } });
  } catch {
    return Response.json({ authenticated: false });
  }
}
