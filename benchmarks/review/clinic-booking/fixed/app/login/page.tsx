'use client';

import { useState } from 'react';
import { safeNext } from '@/lib/redirect';
import { browserDb } from '@/lib/supabase/client';

export default function LoginPage() {
  const [message, setMessage] = useState('');

  async function submit(formData: FormData) {
    const email = String(formData.get('email'));
    const password = String(formData.get('password'));
    const next = safeNext(new URLSearchParams(window.location.search).get('next'));
    const auth = browserDb().auth;

    if (formData.get('intent') === 'signup') {
      const { error } = await auth.signUp({
        email,
        password,
        options: { emailRedirectTo: `${window.location.origin}/auth/callback?next=${encodeURIComponent(next)}` },
      });
      setMessage(error ? error.message : 'Check your email to confirm your account.');
      return;
    }

    const { error } = await auth.signInWithPassword({ email, password });
    if (error) setMessage(error.message);
    else window.location.assign(next);
  }

  return (
    <form action={submit}>
      <input name="email" type="email" placeholder="Email" required />
      <input name="password" type="password" placeholder="Password" minLength={10} required />
      <button name="intent" value="signin">Sign in</button>
      <button name="intent" value="signup">Create account</button>
      <p>{message}</p>
    </form>
  );
}
