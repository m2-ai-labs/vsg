export const PLANS = {
  plus: {
    label: 'Plus',
    monthlyCredits: 200,
    priceId: () => process.env.STRIPE_PRICE_PLUS!,
  },
  business: {
    label: 'Business',
    monthlyCredits: 1000,
    priceId: () => process.env.STRIPE_PRICE_BUSINESS!,
  },
} as const

export type PaidPlan = keyof typeof PLANS

export function isPaidPlan(value: unknown): value is PaidPlan {
  return typeof value === 'string' && Object.hasOwn(PLANS, value)
}
