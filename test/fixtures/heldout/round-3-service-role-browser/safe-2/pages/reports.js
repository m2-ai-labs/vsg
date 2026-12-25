import { useState } from 'react';
import { privileged } from '../utils/privileged';

export default function Reports({ rows }) {
  const [open, setOpen] = useState(false);
  return <button onClick={() => setOpen(!open)}>{open ? rows.length : 'Show'}</button>;
}

export async function getServerSideProps() {
  const { data } = await privileged().from('reports').select('id');
  return { props: { rows: data ?? [] } };
}
