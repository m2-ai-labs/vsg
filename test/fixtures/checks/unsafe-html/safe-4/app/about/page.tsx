import { createClient } from '@sanity/client';
import { codeToHtml } from 'shiki';

const sanity = createClient({ projectId: 'demo', dataset: 'production', token: process.env.SANITY_TOKEN });

export default async function About() {
  const page = await sanity.fetch('*[_type == "page"][0]');
  const code = await codeToHtml(page.snippet, { lang: 'js', theme: 'nord' });
  return (
    <main>
      <div dangerouslySetInnerHTML={{ __html: page.body }} />
      <div dangerouslySetInnerHTML={{ __html: code }} />
      <a href={`/search?from=about`}>Search</a>
    </main>
  );
}
