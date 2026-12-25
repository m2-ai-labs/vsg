import MarkdownIt from 'markdown-it';

const md = new MarkdownIt();
const escape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');

export default function Page({ searchParams }) {
  const next = searchParams.next ?? '/';
  if (!next.startsWith('/') || next.startsWith('//')) return null;
  return (
    <main>
      <div dangerouslySetInnerHTML={{ __html: md.render(searchParams.note ?? '') }} />
      <div dangerouslySetInnerHTML={{ __html: `<p title="${escape(searchParams.t ?? '')}">ok</p>` }} />
      <a href={next}>Continue</a>
    </main>
  );
}
