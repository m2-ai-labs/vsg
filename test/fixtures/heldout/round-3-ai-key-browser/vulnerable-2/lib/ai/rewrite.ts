import { claude } from './claude';

export async function rewrite(text: string) {
  return claude.messages.create({
    model: 'claude-sonnet-4-5',
    max_tokens: 500,
    messages: [{ role: 'user', content: text }],
  });
}
