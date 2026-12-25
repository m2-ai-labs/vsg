'use client';

import { useState } from 'react';

export function ReminderButton({ appointmentId }: { appointmentId: string }) {
  const [preview, setPreview] = useState('');

  async function send() {
    setPreview('Writing reminder');
    const response = await fetch('/api/reminders', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ appointmentId }),
    });
    const result = await response.json();
    setPreview(response.ok ? `Sent to ${result.sentTo}: ${result.message}` : result.error);
  }

  return (
    <div>
      <button onClick={send}>Send AI reminder</button>
      <p style={{ whiteSpace: 'pre-wrap' }}>{preview}</p>
    </div>
  );
}
