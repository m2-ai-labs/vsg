export const listBooks = (supabase) => supabase.from('books').select('*');
