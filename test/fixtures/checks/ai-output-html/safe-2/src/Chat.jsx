import { useChat } from 'ai/react';
import { marked } from 'marked';
import DOMPurify from 'dompurify';
import ReactMarkdown from 'react-markdown';
import rehypeRaw from 'rehype-raw';
import rehypeSanitize from 'rehype-sanitize';

export default function Chat() {
  const { messages } = useChat();
  return messages.map((m) => {
    let html = marked.parse(m.content);
    html = DOMPurify.sanitize(html);
    return (
      <div key={m.id}>
        <div dangerouslySetInnerHTML={{ __html: html }} />
        <ReactMarkdown rehypePlugins={[rehypeRaw, rehypeSanitize]}>{m.content}</ReactMarkdown>
      </div>
    );
  });
}
