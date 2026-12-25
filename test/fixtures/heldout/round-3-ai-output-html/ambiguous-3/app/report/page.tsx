import MarkdownIt from 'markdown-it';
import { generateText } from 'ai';
import { openai } from '@ai-sdk/openai';
import { loadSettings } from '@acme-fake/settings';

export default async function ReportPage() {
  const options = await loadSettings('markdown');
  const md = new MarkdownIt(options);

  const { text } = await generateText({
    model: openai('gpt-4o-mini'),
    prompt: 'Write a weekly status report in markdown.',
  });

  return <article dangerouslySetInnerHTML={{ __html: md.render(text) }} />;
}
