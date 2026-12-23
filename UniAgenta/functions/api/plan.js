import { callGemini } from '../_gemini.js';

export async function onRequestPost({ request, env }) {
  try {
    const { goal, content, lang } = await request.json();
    const prompt = `Create a concise study plan in language "${lang || 'he'}" for goal: "${goal}".\nMaterial:\n${content || ''}`;
    const plan = await callGemini(env, prompt, false, true);
    return new Response(JSON.stringify({ plan }), { headers: { 'Content-Type': 'application/json' } });
  } catch (e) {
    return new Response(JSON.stringify({ error: e.message }), { status: 500, headers: { 'Content-Type': 'application/json' } });
  }
}
