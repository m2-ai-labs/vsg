import OpenAI from 'openai';
import { useStore } from './store';
export function Chat() {
  const apiKey = useStore((s) => s.apiKey);
  const go = () => new OpenAI({ apiKey: apiKey || import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true }).models.list();
  return <button onClick={go}>Go</button>;
}
