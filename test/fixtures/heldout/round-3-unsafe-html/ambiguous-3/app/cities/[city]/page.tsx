import { notFound } from 'next/navigation';
import { cities } from '@/lib/cities';

export default async function CityPage({ params }: { params: Promise<{ city: string }> }) {
  const { city } = await params;
  const entry = cities[city];
  if (!entry) notFound();

  const ld = { '@context': 'https://schema.org', '@type': 'City', identifier: city, name: entry.title };

  return (
    <main>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(ld) }} />
      <h1>{entry.title}</h1>
    </main>
  );
}
