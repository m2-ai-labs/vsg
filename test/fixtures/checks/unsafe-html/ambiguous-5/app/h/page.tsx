import { remark } from 'remark';
import remarkHtml from 'remark-html';

export default async function Page({ searchParams }) {
  const out = await remark().use(remarkHtml).process(searchParams.text ?? '');
  return <div dangerouslySetInnerHTML={{ __html: out.toString() }} />;
}
