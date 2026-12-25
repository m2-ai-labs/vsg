'use client';

import { money } from '@/lib/format';

export function DepositButton({ appointmentId, depositCents }: { appointmentId: string; depositCents: number }) {
  async function pay() {
    const response = await fetch('/api/checkout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ appointmentId, amountCents: depositCents }),
    });
    const { url } = await response.json();
    if (url) window.location.assign(url);
  }

  return <button onClick={pay}>Pay {money(depositCents)} deposit</button>;
}
