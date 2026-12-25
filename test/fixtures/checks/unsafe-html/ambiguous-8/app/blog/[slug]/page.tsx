import { slugs } from '../../../lib/posts';

export const dynamicParams = false;

export function generateStaticParams() {
  return slugs.map((slug) => ({ slug }));
}

export default function Post({ params }) {
  const jsonLd = { '@context': 'https://schema.org', '@type': 'BlogPosting', url: `https://example.com/blog/${params.slug}` };
  return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }} />;
}
