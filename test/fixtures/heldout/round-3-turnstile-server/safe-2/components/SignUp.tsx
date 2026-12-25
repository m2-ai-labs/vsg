'use client';
import { useState } from 'react';
import { Turnstile } from '@marsidev/react-turnstile';
import { supabase } from '../lib/supabase';

export default function SignUp() {
  const [captchaToken, setCaptchaToken] = useState<string>();
  const submit = (data: FormData) =>
    supabase.auth.signUp({
      email: String(data.get('email')),
      password: String(data.get('password')),
      options: { captchaToken },
    });
  return (
    <form action={submit}>
      <input name="email" />
      <input name="password" type="password" />
      <Turnstile siteKey={process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY!} onSuccess={setCaptchaToken} />
    </form>
  );
}
