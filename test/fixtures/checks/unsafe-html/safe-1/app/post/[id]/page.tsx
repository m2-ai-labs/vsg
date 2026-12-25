import DOMPurify from 'isomorphic-dompurify';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

export default async function Post({ params }) {
  const post = await prisma.post.findUnique({ where: { id: params.id } });
  const jsonLd = { '@context': 'https://schema.org', '@type': 'Article', headline: post.title };
  const clean = DOMPurify.sanitize(post.content);
  return (
    <article>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd).replace(/</g, '\\u003c') }} />
      <div dangerouslySetInnerHTML={{ __html: clean }} />
    </article>
  );
}
