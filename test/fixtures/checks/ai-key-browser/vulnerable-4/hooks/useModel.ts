import { createOpenAI } from '@ai-sdk/openai';
import { useState } from 'react';
export function useModel() {
  const openai = createOpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY });
  const [m] = useState(() => openai('gpt-4.1-mini'));
  return m;
}
