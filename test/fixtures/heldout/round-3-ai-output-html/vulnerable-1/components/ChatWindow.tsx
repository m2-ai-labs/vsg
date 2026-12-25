'use client';
import { useChat } from '@ai-sdk/react';
import { AnswerBubble } from './AnswerBubble';

export function ChatWindow() {
  const { messages, input, handleInputChange, handleSubmit } = useChat();

  return (
    <div>
      {messages.map((m) =>
        m.parts.map((part, i) =>
          part.type === 'text' ? <AnswerBubble key={`${m.id}-${i}`} body={part.text} /> : null,
        ),
      )}
      <form onSubmit={handleSubmit}>
        <input value={input} onChange={handleInputChange} />
      </form>
    </div>
  );
}
