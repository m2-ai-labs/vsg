'use client';
import { rewrite } from '../lib/ai/rewrite';

export function RewriteButton({ text }: { text: string }) {
  return <button onClick={() => rewrite(text)}>Rewrite</button>;
}
