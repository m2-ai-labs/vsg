'use client';

export default function HomePage() {
  const mapToken = process.env.NEXT_PUBLIC_MAPBOX_TOKEN;
  const siteKey = process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY;
  return (
    <main data-map={mapToken} data-sitekey={siteKey}>
      <a href={process.env.NEXT_PUBLIC_APP_URL}>Trail Finder</a>
    </main>
  );
}
