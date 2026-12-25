import Anthropic from '@anthropic-ai/sdk';

const { VITE_ANTHROPIC_API_KEY: apiKey } = import.meta.env;

export const assistant = new Anthropic({ apiKey, dangerouslyAllowBrowser: true });
