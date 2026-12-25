import { supabase } from '../../lib/supabase';

export default async function Recipes() {
  const { data } = await supabase.from('recipes').select('id, title');
  const { data: tags } = await supabase.from('tags').select('name');
  return <pre>{JSON.stringify({ data, tags })}</pre>;
}
