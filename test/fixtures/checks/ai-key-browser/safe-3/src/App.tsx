import OpenAI from 'openai';
import type { ChatCompletion } from 'openai/resources';
import type { Result } from './types';
const local = new OpenAI({ baseURL: 'http://localhost:11434/v1', apiKey: 'ollama', dangerouslyAllowBrowser: true });
export default function App() {
  const go = () => fetch('/api/chat', { method: 'POST', headers: { Authorization: `Bearer ${localStorage.getItem('session')}` } });
  const models = () => fetch('https://openrouter.ai/api/v1/models');
  return null;
}
