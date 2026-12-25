'use client';
import { useState } from 'react';
import { invite } from './actions';

export default function InviteForm() {
  const [email, setEmail] = useState('');
  return (
    <form action={() => invite(email)}>
      <input value={email} onChange={(e) => setEmail(e.target.value)} />
    </form>
  );
}
