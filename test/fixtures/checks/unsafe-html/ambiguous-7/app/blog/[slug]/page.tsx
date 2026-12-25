import { notFound } from 'next/navigation';
import { getPost } from '../../../lib/posts';

export default async function Post({ params }) {
  const post = await getPost(params.slug);
  if (!post) notFound();
  const jsonLd = { '@context': 'https://schema.org', '@type': 'BlogPosting', url: `https://example.com/blog/${params.slug}` };
  return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }} />;
}
