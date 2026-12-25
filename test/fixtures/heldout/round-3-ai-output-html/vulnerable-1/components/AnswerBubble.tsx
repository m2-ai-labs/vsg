import { marked } from 'marked';

export function AnswerBubble({ body }: { body: string }) {
  const html = marked.parse(body) as string;
  return <div className="bubble" dangerouslySetInnerHTML={{ __html: html }} />;
}
