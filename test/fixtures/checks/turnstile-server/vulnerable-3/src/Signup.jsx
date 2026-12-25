import Turnstile from 'react-turnstile';
import { useState } from 'react';

export default function Signup() {
  const [ok, setOk] = useState(false);
  async function check(token) {
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: JSON.stringify({ secret: import.meta.env.VITE_TURNSTILE_SECRET, response: token }) });
    const data = await res.json();
    if (data.success) setOk(true);
  }
  return <Turnstile sitekey="1x00000000000000000000AA" onVerify={check} />;
}
