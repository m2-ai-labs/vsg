import OpenAI from 'openai';
import { useStore } from './store';
export function Chat() {
  const model = useStore((s) => s.model);
  const go = () => {
    const saved = JSON.parse(localStorage.getItem('settings') ?? '{}');
    return new OpenAI({ apiKey: saved.apiKey, dangerouslyAllowBrowser: true }).responses.create({ model, input: 'hi' });
  };
  return <button onClick={go}>Go</button>;
}
