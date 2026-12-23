import { callGemini } from '../_gemini.js';

export async function onRequestPost({ request, env }) {
  try {
    const { title, content, lang } = await request.json();
    const prompt = `Generate 3 multiple-choice study questions in language "${lang || 'he'}" about "${title}".
Material: ${content || ''}
Return JSON strictly in this format:
{"questions":[{"q":"...","options":["...","...","...","..."],"correct":0,"explanation":"..."}]}`;
    const raw = await callGemini(env, prompt, true, false);
    const parsed = JSON.parse(raw);
    return new Response(JSON.stringify(parsed), { headers: { 'Content-Type': 'application/json' } });
  } catch (e) {
    return new Response(JSON.stringify({ error: e.message }), { status: 500, headers: { 'Content-Type': 'application/json' } });
  }
}
