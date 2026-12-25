const FAQ = { '@context': 'https://schema.org', '@type': 'FAQPage' };
const ICON = '<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="4" /></svg>';

export default function Home() {
  return (
    <main>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(FAQ) }} />
      <span dangerouslySetInnerHTML={{ __html: ICON }} />
    </main>
  );
}
