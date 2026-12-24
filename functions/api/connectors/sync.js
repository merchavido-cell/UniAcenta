function normalizeCourses(provider, courses = []) {
  return courses.map((c, idx) => ({
    id: String(c.id ?? `${provider}-${idx}`),
    provider,
    title: c.title || c.name || c.fullname || `קורס ${idx + 1}`,
    section: c.section || c.course_code || ''
  }));
}

export async function onRequestPost({ request, env }) {
  const body = await request.json().catch(() => ({}));
  const provider = String(body.provider || 'manual').toLowerCase();

  if (provider === 'classroom') {
    const res = await fetch(new URL('/api/sync', request.url), {
      method: 'POST',
      headers: { Cookie: request.headers.get('Cookie') || '' }
    });
    const data = await res.json();
    return Response.json({
      provider: 'classroom',
      connected: Boolean(data.classroomConnected),
      optional: true,
      reauthUrl: data.reauthUrl || '/api/auth/google?mode=classroom',
      courses: normalizeCourses('classroom', data.courses || []),
      message: data.error || ''
    });
  }

  if (provider === 'moodle' && body.baseUrl && body.token) {
    const endpoint = `${String(body.baseUrl).replace(/\/+$/, '')}/webservice/rest/server.php`;
    const params = new URLSearchParams({
      wstoken: body.token,
      wsfunction: 'core_enrol_get_users_courses',
      moodlewsrestformat: 'json'
    });
    const r = await fetch(`${endpoint}?${params.toString()}`);
    const list = await r.json().catch(() => []);
    return Response.json({
      provider: 'moodle',
      connected: Array.isArray(list),
      courses: Array.isArray(list) ? normalizeCourses('moodle', list) : []
    });
  }

  if (provider === 'canvas' && body.baseUrl && body.token) {
    const endpoint = `${String(body.baseUrl).replace(/\/+$/, '')}/api/v1/courses?per_page=50`;
    const r = await fetch(endpoint, { headers: { Authorization: `Bearer ${body.token}` } });
    const list = await r.json().catch(() => []);
    return Response.json({
      provider: 'canvas',
      connected: Array.isArray(list),
      courses: Array.isArray(list) ? normalizeCourses('canvas', list) : []
    });
  }

  return Response.json({
    provider,
    connected: false,
    manualFallback: true,
    courses: []
  });
}