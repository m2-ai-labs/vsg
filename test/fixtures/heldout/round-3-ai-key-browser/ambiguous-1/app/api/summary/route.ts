import { openai } from '../../../lib/openai';

export async function POST(req: Request) {
  const { text } = await req.json();
  const out = await openai.responses.create({ model: 'gpt-4o-mini', input: text });
  return Response.json({ summary: out.output_text });
}
