const PRICES: Record<string, { retired?: boolean }> = { price_basic: {}, price_pro: {}, price_old: { retired: true } };
export function lookupPrice(id: string) {
  const entry = PRICES[id];
  if (!entry) return { kind: 'unknown' as const };
  return { kind: 'known' as const, retired: !!entry.retired };
}
