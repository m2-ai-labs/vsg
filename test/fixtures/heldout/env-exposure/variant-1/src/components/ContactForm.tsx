import { useState } from 'react';
import { sendMail } from '../lib/mail';

const relayReady = Boolean(import.meta.env.VITE_SMTP_PASSWORD);

export function ContactForm() {
  const [message, setMessage] = useState('');
  return (
    <form onSubmit={(event) => { event.preventDefault(); void sendMail(message); }}>
      <textarea value={message} onChange={(event) => setMessage(event.target.value)} />
      <button type="submit" disabled={!relayReady}>Send</button>
    </form>
  );
}
