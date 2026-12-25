/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  env: {
    APP_VERSION: '1.4.0',
    BILLING_CLIENT: process.env.STRIPE_SECRET_KEY,
    HAS_STRIPE: !!process.env.STRIPE_SECRET_KEY,
  },
};

export default nextConfig;
