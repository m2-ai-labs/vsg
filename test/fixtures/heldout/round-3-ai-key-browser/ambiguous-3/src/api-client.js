import OpenAI from 'openai';

export const relay = new OpenAI({
  baseURL: 'https://llm.acme-relay.io/v1',
  apiKey: import.meta.env.VITE_RELAY_TOKEN,
  dangerouslyAllowBrowser: true,
});
