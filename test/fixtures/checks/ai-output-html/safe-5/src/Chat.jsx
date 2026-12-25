import { useChat } from 'ai/react';
import { micromark } from 'micromark';

export default function Chat() {
  const { messages } = useChat();
  return messages.map((m) => <div key={m.id} dangerouslySetInnerHTML={{ __html: micromark(m.content) }} />);
}
