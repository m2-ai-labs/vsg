'use client';
import { useChat } from '@ai-sdk/react';
import { marked } from 'marked';

export default function Chat() {
  const { messages, input, handleInputChange, handleSubmit } = useChat();
  return (
    <div>
      {messages.map((m) => (
        <div key={m.id} dangerouslySetInnerHTML={{ __html: marked.parse(m.content) }} />
      ))}
      <form onSubmit={handleSubmit}><input value={input} onChange={handleInputChange} /></form>
    </div>
  );
}
