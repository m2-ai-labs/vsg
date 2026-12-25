import OpenAI from 'openai';
import { useStore } from './store';
export function Chat() {
  const apiKey = useStore((s) => s.apiKey);
  return <button onClick={() => new OpenAI({ apiKey: apiKey, dangerouslyAllowBrowser: true }).models.list()}>Go</button>;
}
