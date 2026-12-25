'use client';
import { Turnstile } from '@marsidev/react-turnstile';
import { useState } from 'react';

export default function ContactForm() {
  const [token, setToken] = useState('');
  async function submit(e) {
    e.preventDefault();
    await fetch('https://api.example.com/contact', { method: 'POST', body: JSON.stringify({ token, message: e.target.message.value }) });
  }
  return (
    <form onSubmit={submit}>
      <textarea name="message" />
      <Turnstile siteKey={process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY!} onSuccess={setToken} />
      <button>Send</button>
    </form>
  );
}
