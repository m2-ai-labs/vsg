'use client';
import { useSearchParams } from 'next/navigation';

export default function SearchPage() {
  const searchParams = useSearchParams();
  const query = searchParams.get('q') ?? '';
  return <h1 dangerouslySetInnerHTML={{ __html: `Results for <em>${query}</em>` }} />;
}
