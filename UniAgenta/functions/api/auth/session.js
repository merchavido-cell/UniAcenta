export async function onRequestGet({ env }) {
  const clientId = env.GOOGLE_CLIENT_ID;
  const redirectUri = env.GOOGLE_REDIRECT_URI || `${env.APP_BASE_URL || 'https://uniagenta.pages.dev'}/api/auth/google/callback`;
  if (!clientId) {
    return new Response(JSON.stringify({ error: 'Missing GOOGLE_CLIENT_ID' }), {
      status: 500, headers: { 'Content-Type': 'application/json' }
    });
  }
  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid email profile',
    access_type: 'offline',
    prompt: 'consent'
  });
  return new Response(JSON.stringify({
    authUrl: `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`
  }), { headers: { 'Content-Type': 'application/json' } });
}
