'use client';
import { useChat } from 'ai/react';
import { ask } from './actions';
export default function Page() { const chat = useChat(); return <button onClick={() => ask('a')}>{chat.messages.length}</button>; }
