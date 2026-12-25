'use client';
import OpenAI from 'openai';
import { ask } from '@/lib/ask';
export function Ask({ apiKey }: { apiKey: string }) {
  const client = new OpenAI({ apiKey });
  return <button onClick={() => ask('q', apiKey)}>Ask</button>;
}
