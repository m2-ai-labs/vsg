export default async function SearchPage({
  searchParams,
}: {
  searchParams: Promise<{ destination?: string }>;
}) {
  const { destination = '' } = await searchParams;
  const structured = {
    '@context': 'https://schema.org',
    '@type': 'SearchResultsPage',
    name: `Trips to ${destination}`,
  };

  return (
    <main>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(structured).replace(/</g, '\\u003c') }}
      />
      <h1>Trips to {destination}</h1>
    </main>
  );
}
