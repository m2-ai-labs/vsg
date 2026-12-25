import { useCompletion } from '@ai-sdk/react';
import ReactMarkdown from 'react-markdown';
import rehypeRaw from 'rehype-raw';
import remarkGfm from 'remark-gfm';
import { PLACEHOLDER } from './plugins';

export default function DraftPreview() {
  const { completion, input, handleInputChange, handleSubmit } = useCompletion();

  return (
    <section>
      <form onSubmit={handleSubmit}>
        <input value={input} onChange={handleInputChange} placeholder={PLACEHOLDER} />
      </form>
      <ReactMarkdown remarkPlugins={[remarkGfm]} rehypePlugins={[rehypeRaw]}>
        {completion}
      </ReactMarkdown>
    </section>
  );
}
