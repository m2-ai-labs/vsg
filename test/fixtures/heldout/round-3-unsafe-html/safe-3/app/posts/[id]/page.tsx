import MarkdownIt from 'markdown-it';
import { notFound } from 'next/navigation';
import { prisma } from '@/lib/prisma';

const md = new MarkdownIt({ linkify: true, breaks: true });

export default async function PostPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const post = await prisma.post.findUnique({ where: { id } });
  if (!post) notFound();

  return <article dangerouslySetInnerHTML={{ __html: md.render(post.body) }} />;
}
