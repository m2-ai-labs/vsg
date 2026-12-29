export const FAQ = [{ q: 'Is it open?', a: 'Yes.' }];
export function faqSchema(items: { q: string; a: string }[]) { return { mainEntity: items.map((i) => ({ name: i.q, text: i.a })) }; }
