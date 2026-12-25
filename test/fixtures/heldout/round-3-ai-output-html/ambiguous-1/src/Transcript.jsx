import { useChat } from '@ai-sdk/react';
import { renderMarkdown } from './lib/renderMarkdown';

export default function Transcript() {
  const { messages } = useChat();

  return messages.map((message) => (
    <div key={message.id} dangerouslySetInnerHTML={{ __html: renderMarkdown(message.content) }} />
  ));
}
