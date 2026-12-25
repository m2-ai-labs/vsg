'use server';
import OpenAI from 'openai';
export async function ask(q: string) { const c = new OpenAI({ apiKey: process.env.OPENAI_API_KEY }); return c.responses.create({ model: 'm', input: q }); }
