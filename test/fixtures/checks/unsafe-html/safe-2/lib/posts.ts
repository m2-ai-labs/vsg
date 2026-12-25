import fs from 'node:fs';
import path from 'node:path';
import matter from 'gray-matter';
import { remark } from 'remark';
import html from 'remark-html';

export async function getPost(slug: string) {
  const file = fs.readFileSync(path.join(process.cwd(), 'posts', slug + '.md'), 'utf8');
  const { data, content } = matter(file);
  const processed = await remark().use(html).process(content);
  return { title: data.title, contentHtml: processed.toString() };
}
