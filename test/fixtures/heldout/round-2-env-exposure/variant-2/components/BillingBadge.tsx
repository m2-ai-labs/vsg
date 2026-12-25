'use client';

export function BillingBadge() {
  return <span>v{process.env.APP_VERSION}</span>;
}
