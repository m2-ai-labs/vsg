import { supabase } from './lib/supabaseClient';
export default function App() { return <button onClick={() => supabase.from('notes').delete().neq('id', 0)}>Clear</button>; }
