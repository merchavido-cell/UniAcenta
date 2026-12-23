require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cookieParser = require('cookie-parser');
const fetch = require('node-fetch');

const app = express();
const PORT = process.env.PORT || 3000;
const APP_BASE_URL = process.env.APP_BASE_URL || `http://localhost:${PORT}`;
const SESSION_SECRET = process.env.SESSION_SECRET || 'dev_secret_change_me';

app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// In-memory session store (replace with Redis/DB for production)
const sessions = new Map();

function signSessionId(id) {
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(id).digest('hex');
  return `${id}.${sig}`;
}

function verifySessionCookie(val) {
  if (!val || typeof val !== 'string') return null;
  const parts = val.split('.');
  if (parts.length !== 2) return null;
  const [id, sig] = parts;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(id).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  return id;
}

function getSession(req, res) {
  const raw = req.cookies?.sa_sid;
  let sid = verifySessionCookie(raw);
  if (!sid || !sessions.has(sid)) {
    sid = crypto.randomBytes(24).toString('hex');
    sessions.set(sid, {
      createdAt: Date.now(),
      google: null,
      connectors: {}
    });
    res.cookie('sa_sid', signSessionId(sid), {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      maxAge: 1000 * 60 * 60 * 24 * 7
    });
  }
  return { sid, data: sessions.get(sid) };
}

// --- Session & Auth status ---
app.get('/api/auth/session', (req, res) => {
  const { data } = getSession(req, res);
  const hasGoogle = Boolean(data.google?.access_token);
  res.json({
    connected: hasGoogle || Object.keys(data.connectors).length > 0,
    providers: {
      google: hasGoogle,
      connectors: Object.keys(data.connectors)
    },
    authUrl: `${APP_BASE_URL}/api/auth/google/start`
  });
});

// --- Real Google OAuth 2.0 flow ---
app.get('/api/auth/google/start', (req, res) => {
  const { sid, data } = getSession(req, res);
  if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_REDIRECT_URI) {
    return res.status(500).json({ error: 'Missing GOOGLE_CLIENT_ID or GOOGLE_REDIRECT_URI in .env' });
  }
  const state = crypto.randomBytes(16).toString('hex');
  data.oauthState = state;
  sessions.set(sid, data);

  const scopes = [
    'openid',
    'email',
    'profile',
    'https://www.googleapis.com/auth/classroom.courses.readonly',
    'https://www.googleapis.com/auth/classroom.coursework.me.readonly',
    'https://www.googleapis.com/auth/classroom.announcements.readonly'
  ].join(' ');

  const params = new URLSearchParams({
    client_id: process.env.GOOGLE_CLIENT_ID,
    redirect_uri: process.env.GOOGLE_REDIRECT_URI,
    response_type: 'code',
    scope: scopes,
    access_type: 'offline',
    prompt: 'consent',
    state
  });

  res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
});

app.get('/api/auth/google/callback', async (req, res) => {
  const { code, state, error } = req.query;
  const { sid, data } = getSession(req, res);

  if (error) {
    return res.status(400).send(`OAuth error: ${String(error)}`);
  }
  if (!code || !state || state !== data.oauthState) {
    return res.status(400).send('Invalid OAuth state.');
  }

  try {
    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code: String(code),
        client_id: process.env.GOOGLE_CLIENT_ID,
        client_secret: process.env.GOOGLE_CLIENT_SECRET,
        redirect_uri: process.env.GOOGLE_REDIRECT_URI,
        grant_type: 'authorization_code'
      })
    });
    const tokens = await tokenRes.json();
    if (!tokenRes.ok) {
      return res.status(400).json({ error: 'Token exchange failed', details: tokens });
    }

    data.google = {
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token || data.google?.refresh_token,
      expires_at: Date.now() + (tokens.expires_in || 3600) * 1000
    };
    delete data.oauthState;
    sessions.set(sid, data);

    res.send(`<!doctype html><html><body style="font-family:sans-serif;text-align:center;padding:40px;">
      <h2>Connected to Google Classroom ✓</h2>
      <p>You can close this window and return to StudyAgent.</p>
      <script>if (window.opener) { window.opener.postMessage({ type: 'SA_AUTH_OK', provider: 'google' }, '*'); } setTimeout(() => window.close(), 1200);</script>
    </body></html>`);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/logout', (req, res) => {
  const { sid, data } = getSession(req, res);
  data.google = null;
  data.connectors = {};
  sessions.set(sid, data);
  res.json({ ok: true });
});

// --- Register institutional connector (Moodle / Canvas / iCal) ---
app.post('/api/connectors/register', (req, res) => {
  const { sid, data } = getSession(req, res);
  const { provider, baseUrl, token, icalUrl } = req.body || {};
  if (!provider) return res.status(400).json({ error: 'provider required' });
  data.connectors[provider] = { baseUrl, token, icalUrl, updatedAt: Date.now() };
  sessions.set(sid, data);
  res.json({ ok: true, provider });
});

// --- Real material sync ---
app.post('/api/sync', async (req, res) => {
  const { data } = getSession(req, res);
  const { provider, name, url, lang } = req.body || {};

  try {
    if (provider === 'google' && data.google?.access_token) {
      const coursesRes = await fetch('https://classroom.googleapis.com/v1/courses?courseStates=ACTIVE', {
        headers: { Authorization: `Bearer ${data.google.access_token}` }
      });
      const coursesJson = await coursesRes.json();
      const courses = coursesJson.courses || [];

      const lines = [];
      for (const c of courses.slice(0, 8)) {
        lines.push(`Course: ${c.name}`);
        try {
          const cwRes = await fetch(`https://classroom.googleapis.com/v1/courses/${c.id}/courseWork`, {
            headers: { Authorization: `Bearer ${data.google.access_token}` }
          });
          const cwJson = await cwRes.json();
          for (const cw of (cwJson.courseWork || []).slice(0, 5)) {
            lines.push(`  - Assignment: ${cw.title}`);
          }
        } catch (_) {}
      }

      return res.json({
        source: 'google_classroom',
        title: 'Google Classroom',
        content: lines.length ? lines.join('\n') : 'Connected, no active courses found.'
      });
    }

    const conn = data.connectors[provider];
    if (provider === 'ical' && (conn?.icalUrl || url)) {
      const target = conn?.icalUrl || url;
      const r = await fetch(target);
      const raw = await r.text();
      const summaries = [...raw.matchAll(/SUMMARY:(.+)/g)].map(m => `- ${m[1].trim()}`);
      return res.json({
        source: 'ical',
        title: name || 'Calendar',
        content: summaries.length ? summaries.join('\n') : raw.slice(0, 2000)
      });
    }

    if (provider === 'canvas' && conn?.baseUrl && conn?.token) {
      const r = await fetch(`${conn.baseUrl.replace(/\/$/, '')}/api/v1/courses?enrollment_state=active`, {
        headers: { Authorization: `Bearer ${conn.token}` }
      });
      const courses = await r.json();
      const lines = (Array.isArray(courses) ? courses : []).map(c => `- ${c.name || c.course_code}`);
      return res.json({ source: 'canvas', title: name || 'Canvas', content: lines.join('\n') });
    }

    if (provider === 'moodle' && conn?.baseUrl && conn?.token) {
      const endpoint = `${conn.baseUrl.replace(/\/$/, '')}/webservice/rest/server.php?wstoken=${encodeURIComponent(conn.token)}&wsfunction=core_enrol_get_users_courses&moodlewsrestformat=json`;
      const r = await fetch(endpoint);
      const courses = await r.json();
      const lines = (Array.isArray(courses) ? courses : []).map(c => `- ${c.fullname || c.shortname}`);
      return res.json({ source: 'moodle', title: name || 'Moodle', content: lines.join('\n') });
    }

    return res.status(400).json({
      error: 'Not connected to this provider yet. Authenticate via Google OAuth or register a connector.',
      lang: lang || 'en'
    });
  } catch (err) {
    res.status(502).json({ error: err.message });
  }
});

// --- Server-side Gemini proxy (40-language aware) ---
async function askGemini(prompt, lang = 'en') {
  if (!process.env.GEMINI_API_KEY) {
    throw new Error('Missing GEMINI_API_KEY on server.');
  }
  const model = process.env.GEMINI_MODEL || 'gemini-2.5-flash';
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(process.env.GEMINI_API_KEY)}`;
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      contents: [{
        parts: [{
          text: `Respond strictly in language code "${lang}".\n\n${prompt}`
        }]
      }]
    })
  });
  const json = await r.json();
  if (!r.ok) throw new Error(json.error?.message || 'Gemini API error');
  return json.candidates?.[0]?.content?.parts?.[0]?.text || '';
}

app.post('/api/chat', async (req, res) => {
  try {
    const { question, content, lang } = req.body || {};
    const reply = await askGemini(`Study material:\n${content || ''}\n\nQuestion: ${question}`, lang);
    res.json({ reply });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/plan', async (req, res) => {
  try {
    const { goal, content, lang } = req.body || {};
    const plan = await askGemini(`Study material:\n${content || ''}\n\nGoal: ${goal}\nCreate a concise, actionable study plan.`, lang);
    res.json({ plan });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/quiz', async (req, res) => {
  try {
    const { title, content, lang } = req.body || {};
    const raw = await askGemini(
      `Create 3 multiple-choice study questions as strict JSON (no markdown fences) with shape: {"questions":[{"q":"...","options":["...","...","...","..."],"correct":0,"explanation":"..."}]}\nTopic: ${title}\nMaterial:\n${content}`,
      lang
    );
    const cleaned = raw.replace(/```json|```/g, '').trim();
    const parsed = JSON.parse(cleaned);
    res.json(parsed);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.listen(PORT, () => {
  console.log(`StudyAgent server running at ${APP_BASE_URL}`);
});
