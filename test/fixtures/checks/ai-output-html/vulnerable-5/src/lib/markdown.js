import { marked } from 'marked';
export function renderMarkdown(source) {
  return marked.parse(source);
}
