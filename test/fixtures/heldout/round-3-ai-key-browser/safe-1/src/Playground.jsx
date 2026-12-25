import { useState } from 'react';
import OpenAI from 'openai';

export default function Playground() {
  const [apiKeyInput, setApiKeyInput] = useState(() => localStorage.getItem('openai_key') ?? '');

  async function run() {
    localStorage.setItem('openai_key', apiKeyInput);
    const client = new OpenAI({ apiKey: apiKeyInput, dangerouslyAllowBrowser: true });
    await client.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: 'hi' }] });
  }

  return (
    <>
      <input type="password" value={apiKeyInput} onChange={(e) => setApiKeyInput(e.target.value)} />
      <button onClick={run}>Run</button>
    </>
  );
}
