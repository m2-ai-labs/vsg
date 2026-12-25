import OpenAI from 'npm:openai';
const c = new OpenAI({ apiKey: Deno.env.get('OPENAI_API_KEY') });
Deno.serve(async () => new Response('ok'));
