'use client';
import { useState } from 'react';
import { Turnstile } from '@marsidev/react-turnstile';

export default function ContactForm() {
  const [token, setToken] = useState('');
  async function submit(data: FormData) {
    await fetch('https://forms.acme-backend.io/v1/leads', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: data.get('email'), token }),
    });
  }
  return (
    <form action={submit}>
      <input name="email" type="email" />
      <Turnstile siteKey={process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY!} onSuccess={setToken} />
      <button>Send</button>
    </form>
  );
}
