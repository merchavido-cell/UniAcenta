import { gemini, handler } from './_shared.js';

export const onRequestPost = handler('plan', async (env, body, lang, material) => ({
  plan: await gemini(env, `You are a study coach. Answer in ${lang}, plain text. Today is ${new Date().toISOString().slice(0, 10)}. First say what the data shows (overdue work, upcoming deadlines, grades, teacher announcements, weak topics), then give a prioritized study plan.`,
    `Material:\n${material}\n\nGoal:\n${body.goal}`)
}));
