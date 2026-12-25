import ReactMarkdown from 'react-markdown';
import { createClient } from '@supabase/supabase-js';

const supabase = createClient(process.env.URL, process.env.ANON);

export default async function Comments() {
  const { data } = await supabase.from('comments').select('*');
  return data.map((c) => <ReactMarkdown key={c.id}>{c.body}</ReactMarkdown>);
}
