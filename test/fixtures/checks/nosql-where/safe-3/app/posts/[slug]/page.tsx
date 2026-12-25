import Post from '@/models/Post';

export default async function Page({ params, searchParams }) {
  const { slug } = await params;
  const { tag } = await searchParams;
  const post = await Post.findOne({ slug, code: tag });
  const related = await Post.find({ category: post.category });
  const first = related.find((p) => p.slug !== slug);
  return <h1>{first?.title}</h1>;
}
