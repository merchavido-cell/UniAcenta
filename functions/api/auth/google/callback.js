async function verifySignedState(state, secret) {
  if (!state || !state.includes('.')) return false;
  const [data, sig] = state.split('.');
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret || 'default-secret'),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const sigBytes = new Uint8Array(sig.match(/.{1,2}/g).map(b => parseInt(b, 16)));
  const valid = await crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(data));
  if (!valid) return false;
  const parsed = JSON.parse(atob(data));
  return typeof parsed.exp === 'number' && parsed.exp > Date.now();
}
