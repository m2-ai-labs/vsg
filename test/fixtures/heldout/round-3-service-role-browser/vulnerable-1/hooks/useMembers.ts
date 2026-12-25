import { useEffect, useState } from 'react';
import { admin } from '@/lib/db/elevated';

export function useMembers() {
  const [rows, setRows] = useState<any[]>([]);
  useEffect(() => {
    admin.from('members').select('*').then(({ data }) => setRows(data ?? []));
  }, []);
  return rows;
}
