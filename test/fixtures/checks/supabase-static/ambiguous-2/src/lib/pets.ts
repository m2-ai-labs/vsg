import { createClient } from '@supabase/supabase-js';

const supabase = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!);

export const listPets = () => supabase.from('pets').select('*');
export const addVisit = (petId: string) => supabase.from("visits").insert({ pet_id: petId });
