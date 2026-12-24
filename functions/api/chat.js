import { gemini, handler } from './_shared.js';

export const onRequestPost = handler('reply', async (env, body, lang, material) => ({
  reply: await gemini(env, `You are a study tutor. Answer in ${lang}. Explain clearly and help the student learn.`,
    `Material:\n${material}\n\nQuestion:\n${body.question}`)
}));
