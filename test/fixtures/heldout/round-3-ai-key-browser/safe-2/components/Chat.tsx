'use client';
import { useChat } from 'ai/react';

export function Chat() {
  const { messages, input, handleInputChange, handleSubmit } = useChat({ api: '/api/chat' });
  const ping = () => fetch('/api/chat', { method: 'POST', headers: { Authorization: 'Bearer session' }, body: '{"messages":[]}' });
  return (
    <form onSubmit={handleSubmit} onFocus={ping}>
      {messages.map((m) => <p key={m.id}>{m.content}</p>)}
      <input value={input} onChange={handleInputChange} />
    </form>
  );
}
