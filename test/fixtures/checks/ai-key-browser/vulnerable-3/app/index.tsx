import { OPENAI_KEY } from '../constants/keys';
import { describe } from '../services/gemini';
export default function Home() {
  const send = () => fetch('https://api.openai.com/v1/chat/completions', { method: 'POST', headers: { Authorization: `Bearer ${OPENAI_KEY}` } });
  return null;
}
