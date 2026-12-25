import Anthropic from '@anthropic-ai/sdk';
const key = process.env.NEXT_PUBLIC_ANTHROPIC_API_KEY ?? '';
export const claude = new Anthropic({ apiKey: key });
