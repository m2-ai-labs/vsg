export function priceItems(catalog: { id: string; cents: number }[], choices: string[]) {
  return catalog.filter((c) => choices.includes(c.id)).reduce((sum, c) => sum + c.cents, 0);
}
export function feeFor(total: number, plan: { percent: number }) { return Math.round((total * plan.percent) / 100); }
