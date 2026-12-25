import MarkdownIt from 'markdown-it';

const md = new MarkdownIt({ html: true, linkify: true });

export default function Draft({ searchParams }) {
  return <div dangerouslySetInnerHTML={{ __html: md.render(searchParams.draft ?? '') }} />;
}
