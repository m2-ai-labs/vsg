import { useState } from 'react';
import ReCAPTCHA from 'react-google-recaptcha';

export default function Contact() {
  const [token, setToken] = useState('');
  function submit(e) {
    e.preventDefault();
    const body = new URLSearchParams({ 'form-name': 'contact', email: e.target.email.value, 'g-recaptcha-response': token });
    fetch('/', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: body.toString() });
  }
  return (
    <form name="contact" data-netlify="true" data-netlify-recaptcha="true" onSubmit={submit}>
      <input type="hidden" name="form-name" value="contact" />
      <input name="email" type="email" />
      <ReCAPTCHA sitekey={import.meta.env.VITE_RECAPTCHA_SITE_KEY} onChange={setToken} />
      <button>Send</button>
    </form>
  );
}
