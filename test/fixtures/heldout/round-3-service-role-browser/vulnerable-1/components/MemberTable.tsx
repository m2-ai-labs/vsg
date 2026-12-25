'use client';
import { useMembers } from '@/hooks/useMembers';

export default function MemberTable() {
  const rows = useMembers();
  return <ul>{rows.map((r) => <li key={r.id}>{r.email}</li>)}</ul>;
}
