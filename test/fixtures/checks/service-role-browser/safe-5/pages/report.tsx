import { useState } from 'react';
import { supabaseAdmin } from '../lib/admin';
export async function getServerSideProps() {
  const { data } = await supabaseAdmin.from('a').select();
  return { props: { data } };
}
export default function Report({ data }) {
  const [open] = useState(false);
  return <p>{open ? data.length : 0}</p>;
}
