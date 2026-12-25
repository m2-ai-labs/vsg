const PRICES: Record<string, number> = { mug: 900 };
export function computeTotal(items: { id: string; quantity: number }[]) {
  return items.reduce((sum, i) => sum + PRICES[i.id] * i.quantity, 0);
}
