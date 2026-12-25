export default async function BlogPage() {
  const res = await fetch('https://cms.example.com/posts', {
    headers: { 'x-cms-token': process.env.NEXT_PUBLIC_CMS_TOKEN! },
  });
  const posts: { id: string; title: string }[] = await res.json();
  return <ul>{posts.map((p) => <li key={p.id}>{p.title}</li>)}</ul>;
}
