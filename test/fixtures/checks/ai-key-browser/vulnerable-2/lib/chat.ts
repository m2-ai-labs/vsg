import { claude } from './claude';
export const reply = (text: string) => claude.messages.create({ model: 'm', max_tokens: 100, messages: [{ role: 'user', content: text }] });
