import { gemini, handler } from './_shared.js';

export const onRequestPost = handler('error', async (env, body, lang, material) => {
  const text = await gemini(env, `Write 5 multiple-choice questions in ${lang} about the subject matter. Return JSON: {"questions":[{"q":"","options":["","","",""],"correct":0,"explanation":""}]}`,
    `Title: ${body.title}\nMaterial:\n${material}`, true);
  const questions = (JSON.parse(text).questions || []).filter((q) => q.q && Array.isArray(q.options) && q.options[q.correct] !== undefined);
  if (!questions.length) throw new Error('לא נוצרו שאלות');
  return { questions };
});
