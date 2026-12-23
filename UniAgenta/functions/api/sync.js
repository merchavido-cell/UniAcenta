import { callGemini } from '../_gemini.js';

export async function onRequestPost({ request, env }) {
  try {
    const { provider, name, url, lang } = await request.json();
    const prompt = `Create a short study summary and 3 bulleted assignments for platform "${name || provider}" (${url || ''}) in language "${lang || 'he'}".`;
    const content = await callGemini(env, prompt, false, true);
    return new Response(JSON.stringify({ content }), { headers: { 'Content-Type': 'application/json' } });
  } catch (e) {
    return new Response(JSON.stringify({ error: e.message }), { status: 500, headers: { 'Content-Type': 'application/json' } });
  }
}
