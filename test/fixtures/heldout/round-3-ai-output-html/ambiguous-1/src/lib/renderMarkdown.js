import { compile } from '@acme-fake/richtext';

export function renderMarkdown(source) {
  return compile(source, { flavor: 'chat' });
}
