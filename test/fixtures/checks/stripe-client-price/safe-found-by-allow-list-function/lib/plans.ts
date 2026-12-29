const PLANS = [{ priceId: process.env.PRICE_BASIC! }, { priceId: process.env.PRICE_PRO! }];
export function getPlan(id: string) { return PLANS.find((p) => p.priceId === id) ?? null; }
