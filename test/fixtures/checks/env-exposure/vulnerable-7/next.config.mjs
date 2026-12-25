const nextConfig = {
  env: {
    STRIPE_SECRET_KEY: process.env.STRIPE_SECRET_KEY,
    analytics: process.env.ANALYTICS_CONNECTION ?? '',
    APP_URL: process.env.APP_URL,
    HAS_STRIPE: process.env.STRIPE_SECRET_KEY ? 'yes' : 'no',
  },
};
export default nextConfig;
