import { useCompletion } from 'ai/react';
import hljs from 'highlight.js';
import { renderMarkdown } from './lib/render';

export function Answer() {
  const { completion } = useCompletion();
  return (
    <>
      <pre dangerouslySetInnerHTML={{ __html: hljs.highlightAuto(completion).value }} />
      <div dangerouslySetInnerHTML={{ __html: renderMarkdown(completion) }} />
    </>
  );
}
