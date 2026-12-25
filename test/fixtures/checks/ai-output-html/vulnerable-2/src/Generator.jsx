import { useState } from 'react';

export default function Generator() {
  const [result, setResult] = useState('');

  async function run(topic) {
    const res = await fetch('/api/generate', { method: 'POST', body: JSON.stringify({ topic }) });
    const data = await res.json();
    setResult(data.html);
  }

  return (
    <>
      <button onClick={() => run('cats')}>Write</button>
      <article dangerouslySetInnerHTML={{ __html: result }} />
    </>
  );
}
