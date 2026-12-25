'use client';
import { useState } from 'react';
import { Turnstile } from '@marsidev/react-turnstile';

export default function Gate() {
  const [ok, setOk] = useState(false);
  async function check(token: string) {
    const res = await fetch('/api/verify', { method: 'POST', body: JSON.stringify({ token }) });
    const data = await res.json();
    setOk(data.success);
  }
  return ok ? <a href="/download">Download</a> : <Turnstile siteKey="site-key-here" onSuccess={check} />;
}
