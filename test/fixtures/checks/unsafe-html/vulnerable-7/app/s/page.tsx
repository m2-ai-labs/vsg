export default function Page({ searchParams }) {
  const data = { '@context': 'https://schema.org', '@type': 'SearchResultsPage', name: searchParams.q };
  return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(data) }} />;
}
