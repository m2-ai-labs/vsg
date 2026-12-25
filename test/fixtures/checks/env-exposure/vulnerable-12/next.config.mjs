const env = { ANTHROPIC_API_KEY: process.env.ANTHROPIC_API_KEY };
const config = { env, publicRuntimeConfig: { a: process.env.STRIPE_SECRET_KEY } };
config.env = { JWT_SECRET: process.env.JWT_SECRET };
config.webpack = (c, { webpack }) => { c.plugins.push(new webpack.DefinePlugin({ 'process.env.CLERK_SECRET_KEY': JSON.stringify(process.env.CLERK_SECRET_KEY) })); return c; };
export default config;
