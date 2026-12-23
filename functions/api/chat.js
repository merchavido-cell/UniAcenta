import { callGemini } from '../_gemini.js';

export async function onRequestPost({ request, env }) {
  try {
    const { question, content, lang } = await request.json();
    const prompt = `Answer the student's question in language "${lang || 'he'}". Use Google Search if live facts are needed.\nMaterial:\n${content || ''}\nQuestion: ${question}`;
    const reply = await callGemini(env, prompt, false, true);
    return new Response(JSON.stringify({ reply }), { headers: { 'Content-Type': 'application/json' } });
  } catch (e) {
    return new Response(JSON.stringify({ error: e.message }), { status: 500, headers: { 'Content-Type': 'application/json' } });
  }
}
