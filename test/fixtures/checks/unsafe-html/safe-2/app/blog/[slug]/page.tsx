import { getPost } from '../../../lib/posts';

export default async function Blog({ params }) {
  const post = await getPost(params.slug);
  return <div dangerouslySetInnerHTML={{ __html: post.contentHtml }} />;
}
