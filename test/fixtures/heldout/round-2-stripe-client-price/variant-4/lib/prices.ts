const ALLOWED = new Set([process.env.STRIPE_PRICE_BASIC, process.env.STRIPE_PRICE_PRO]);

export const isAllowedPrice = (id: string) => ALLOWED.has(id);
