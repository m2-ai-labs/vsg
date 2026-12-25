'use client';
import { useState } from 'react';
const API = 'https://api.anthropic.com/v1/messages';
export function Summarize() {
  const [out, setOut] = useState('');
  async function go() {
    const res = await fetch(API, { method: 'POST', headers: { 'x-api-key': process.env.NEXT_PUBLIC_ANTHROPIC_API_KEY!, 'anthropic-version': '2023-06-01' }, body: '{}' });
    setOut(await res.text());
  }
  return <button onClick={go}>{out}</button>;
}
