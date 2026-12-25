'use client';
import { useChat } from 'ai/react';
import { ChatMessage } from '@/components/ChatMessage';

export default function Home() {
  const { messages } = useChat();
  return messages.map((m) => <ChatMessage key={m.id} text={m.content} />);
}
