import { useChat } from 'ai/react';
import { renderMarkdown } from './lib/markdown';

export default function Chat() {
  const { messages } = useChat();
  return messages.map((message) => <div key={message.id} dangerouslySetInnerHTML={{ __html: renderMarkdown(message.content) }} />);
}
