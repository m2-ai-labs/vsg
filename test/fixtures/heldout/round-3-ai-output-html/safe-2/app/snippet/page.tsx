import { generateText } from 'ai';
import { anthropic } from '@ai-sdk/anthropic';
import { codeToHtml } from 'shiki';

export default async function SnippetPage() {
  const { text } = await generateText({
    model: anthropic('claude-sonnet-4-5'),
    prompt: 'Write a TypeScript function that debounces another function. Code only.',
  });

  const highlighted = await codeToHtml(text, { lang: 'typescript', theme: 'github-dark' });

  return <div dangerouslySetInnerHTML={{ __html: highlighted }} />;
}
