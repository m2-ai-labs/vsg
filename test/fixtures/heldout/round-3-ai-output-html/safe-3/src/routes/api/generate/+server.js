import OpenAI from 'openai';
import { json } from '@sveltejs/kit';

const client = new OpenAI();

export async function POST({ request }) {
  const { prompt } = await request.json();
  const response = await client.responses.create({ model: 'gpt-4o-mini', input: prompt });
  return json({ reply: response.output_text });
}
