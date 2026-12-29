import { db } from './db';
// const { data } = await db.from("things").select()
/* db.from('others').delete() */
export const templateFiles = {
  'db/001.sql': 'create table public.parts (id int)',
  'lib/x.ts': `await db.from("gadgets").select()`,
  'lib/y.ts': 'await db.from("sprockets").insert({})',
};
export const load = () => db.from('widgets').select();
