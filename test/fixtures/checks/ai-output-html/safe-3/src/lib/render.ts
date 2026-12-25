import DOMPurify from 'dompurify';
import { marked } from 'marked';

export function renderMarkdown(source: string) {
  const raw = marked.parse(source) as string;
  return DOMPurify.sanitize(raw);
}
