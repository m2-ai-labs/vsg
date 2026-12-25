'use client';
import { reply } from '@/lib/chat';
export function Chat() { return <button onClick={() => reply('x')}>Go</button>; }
