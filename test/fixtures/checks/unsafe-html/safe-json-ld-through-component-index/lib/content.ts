export const SITE = { name: 'Acme' };
export const orgSchema = () => ({ '@context': 'https://schema.org', name: SITE.name, year: new Date().getFullYear() });
