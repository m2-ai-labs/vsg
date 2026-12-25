export default defineNuxtConfig({ runtimeConfig: { stripeSecretKey: process.env.STRIPE_SECRET_KEY, public: { siteUrl: 'https://example.test' } } });
