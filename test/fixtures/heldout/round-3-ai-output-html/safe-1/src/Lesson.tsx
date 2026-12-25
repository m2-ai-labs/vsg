import { useChat } from '@ai-sdk/react';
import ReactMarkdown from 'react-markdown';
import rehypeRaw from 'rehype-raw';
import rehypeSanitize from 'rehype-sanitize';

export function Lesson() {
  const { messages } = useChat();

  return (
    <ol>
      {messages.map((message) => (
        <li key={message.id}>
          <ReactMarkdown rehypePlugins={[rehypeRaw, rehypeSanitize]}>{message.content}</ReactMarkdown>
        </li>
      ))}
    </ol>
  );
}
