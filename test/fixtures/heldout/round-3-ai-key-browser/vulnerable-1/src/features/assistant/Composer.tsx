import { useState } from 'react';

const OPENAI_KEY = import.meta.env.VITE_OPENAI_API_KEY;

export function Composer() {
  const [text, setText] = useState('');
  const [reply, setReply] = useState('');
  async function send() {
    const res = await fetch('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${OPENAI_KEY}` },
      body: JSON.stringify({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: text }] }),
    });
    const json = await res.json();
    setReply(json.choices[0].message.content);
  }
  return (
    <>
      <textarea value={text} onChange={(e) => setText(e.target.value)} />
      <button onClick={send}>Send</button>
      <p>{reply}</p>
    </>
  );
}
