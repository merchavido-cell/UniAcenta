export const PROVIDERS = [
  { id: 'classroom', label: 'Google Classroom', mode: 'oauth_optional' },
  { id: 'moodle', label: 'Moodle', mode: 'token' },
  { id: 'canvas', label: 'Canvas LMS', mode: 'token' },
  { id: 'kampus', label: 'קמפוס IL', mode: 'manual' },
  { id: 'coursera', label: 'Coursera', mode: 'manual' }
];

export function bindAuthMessages(onStatus) {
  window.addEventListener('message', (event) => {
    const data = event.data || {};
    if (data.type === 'UA_AUTH_OK') {
      onStatus({ provider: 'classroom', connected: true, message: 'Google Classroom חובר' });
    } else if (data.type === 'UA_AUTH_MISSING_SCOPE') {
      onStatus({
        provider: 'classroom',
        connected: false,
        optional: true,
        reauthUrl: data.reauthUrl || '/api/auth/google?mode=classroom',
        message: 'הכניסה הצליחה; חיבור Classroom נשאר אופציונלי'
      });
    }
  });
}

export async function syncProvider(provider, payload = {}) {
  const res = await fetch('/api/connectors/sync', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ provider, ...payload })
  });
  return res.json();
}