'use client';
import { Turnstile } from '@marsidev/react-turnstile';
import { useState } from 'react';
import { supabase } from '../../lib/supabase';

export default function Login() {
  const [captchaToken, setCaptchaToken] = useState('');
  const submit = () => supabase.auth.signInWithOtp({ email: 'a@example.com', options: { captchaToken } });
  return (<><Turnstile siteKey="1x00000000000000000000AA" onSuccess={setCaptchaToken} /><button onClick={submit}>Go</button></>);
}
