export async function onRequestPost({ request }) {
  try {
    const { provider, name, url } = await request.json();
    const cookieHeader = request.headers.get('Cookie') || '';
    const googleTokenMatch = cookieHeader.match(/google_access_token=([^;]+)/);

    if (provider === 'google') {
      if (!googleTokenMatch) {
        return Response.json({
          ok: false,
          needsGoogleLink: true,
          error: 'כדי למשוך קורסים מ-Google Classroom יש לחבר חשבון Google, או להדביק חומר לימוד ידנית למטה.'
        }, { status: 401 });
      }

      const token = decodeURIComponent(googleTokenMatch[1]);
      const coursesRes = await fetch('https://classroom.googleapis.com/v1/courses?studentId=me&courseStates=ACTIVE', {
        headers: { Authorization: `Bearer ${token}` }
      });

      if (!coursesRes.ok) {
        return Response.json({ error: 'פג תוקף החיבור ל-Google Classroom, נא לחבר מחדש' }, { status: 401 });
      }

      const coursesData = await coursesRes.json();
      const courses = (coursesData.courses || []).map(c => ({
        id: c.id,
        title: c.name,
        section: c.section || '',
        link: c.alternateLink
      }));

      return Response.json({
        ok: true,
        provider: 'Google Classroom',
        items: courses,
        rawText: courses.map(c => `קורס: ${c.title} ${c.section}`).join('\n')
      });
    }

    return Response.json({
      ok: true,
      provider: name || provider,
      items: [],
      message: `הפלטפורמה ${name || provider} (${url || ''}) נבחרה. הדבק את הסילבוס או המטלות בתיבת הטקסט כדי להפעיל את העוזר.`
    });
  } catch (err) {
    return Response.json({ error: err.message || 'שגיאה במשיכת הנתונים' }, { status: 500 });
  }
}
