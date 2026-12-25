import { createClient } from '@supabase/supabase-js';

export const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);

export const tasksFor = (projectId: string) =>
  supabase.from('tasks').select('*').eq('project_id', projectId);
