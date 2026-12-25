import { openai } from '@/lib/openai';
export async function POST() { await openai.models.list(); return new Response('ok'); }
