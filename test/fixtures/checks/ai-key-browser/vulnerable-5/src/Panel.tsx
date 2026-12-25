import OpenAI from 'openai';
export function Panel({ apiKey }: { apiKey?: string }) {
  const go = () => new OpenAI({ apiKey: apiKey ?? import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true }).models.list();
  return <button onClick={go}>Go</button>;
}
