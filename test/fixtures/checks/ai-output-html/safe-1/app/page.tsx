'use client';
import { useChat } from 'ai/react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';

export default function Home() {
  const { messages } = useChat();
  return messages.map((m) => (
    <div key={m.id}>
      <strong>{m.role}</strong>
      <p>{m.content}</p>
      <ReactMarkdown remarkPlugins={[remarkGfm]}>{m.content}</ReactMarkdown>
    </div>
  ));
}
