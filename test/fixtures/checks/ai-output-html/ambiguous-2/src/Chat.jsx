import { useChat } from 'ai/react';
import { useNotice } from 'some-store';

export default function Chat() {
  const { messages } = useChat();
  const notice = useNotice();
  return (
    <>
      <div dangerouslySetInnerHTML={{ __html: notice }} />
      {messages.map((m) => <p key={m.id}>{m.content}</p>)}
    </>
  );
}
