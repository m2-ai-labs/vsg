'use client';
import { useChat } from '@ai-sdk/react';
import { useRemoteConfig } from '@acme-fake/remote-config';

export function AssistantPanel() {
  const { messages, input, handleInputChange, handleSubmit } = useChat();
  const disclaimer = useRemoteConfig('assistant-disclaimer');

  return (
    <aside>
      {messages.map((m) => (
        <p key={m.id}>{m.content}</p>
      ))}
      <form onSubmit={handleSubmit}>
        <input value={input} onChange={handleInputChange} />
      </form>
      <small dangerouslySetInnerHTML={{ __html: disclaimer }} />
    </aside>
  );
}
