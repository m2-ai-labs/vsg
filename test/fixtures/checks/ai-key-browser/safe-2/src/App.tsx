import { useState } from 'react';
import OpenAI from 'openai';
export default function App() {
  const [apiKey, setApiKey] = useState(localStorage.getItem('k') ?? '');
  const run = () => new OpenAI({ apiKey, dangerouslyAllowBrowser: true }).models.list();
  const direct = () => fetch('https://api.openai.com/v1/models', { headers: { Authorization: 'Bearer ' + apiKey } });
  return <input value={apiKey} onChange={(e) => setApiKey(e.target.value)} />;
}
