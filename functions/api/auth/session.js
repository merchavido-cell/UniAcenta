// The login URL is built only in google.js (signed state + Classroom scopes)
export async function onRequestGet() {
  return Response.json({ authUrl: '/api/auth/google?mode=classroom' });
}
