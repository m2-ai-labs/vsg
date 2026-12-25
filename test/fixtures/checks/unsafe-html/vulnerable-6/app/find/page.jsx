import { markMatches } from '@/lib/highlight';
import { products } from '@/lib/products';

export default function Find({ searchParams }) {
  return (
    <ul>
      {products.map((p) => (
        <li key={p.id} dangerouslySetInnerHTML={{ __html: markMatches(p.label, searchParams.q) }} />
      ))}
    </ul>
  );
}
