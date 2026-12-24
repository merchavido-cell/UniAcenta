export async function callGemini(env, prompt, expectJson = false, useGoogleSearch = true) {
  const apiKey = env.GEMINI_API_KEY;
  if (!apiKey) throw new Error('Missing GEMINI_API_KEY');
  const rawModel = (env.GEMINI_MODEL || 'gemini-3.5-flash-lite').trim();
  const model = rawModel.replace(/^models\//, '');
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(apiKey)}`;
  const body = { contents: [{ parts: [{ text: prompt }] }] };
  if (useGoogleSearch && !expectJson) {
    body.tools = [{ google_search: {} }];
  }
  if (expectJson) {
    body.generationConfig = { responseMimeType: 'application/json' };
  }
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  if (!res.ok) {
    throw new Error(`Gemini error ${res.status}: ${await res.text()}`);
  }
  const data = await res.json();
  return data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
}
