import OpenAI from 'openai';
export async function connect() {
  const { key } = await (await fetch('/api/key')).json();
  return new OpenAI({ apiKey: key, dangerouslyAllowBrowser: true });
}
