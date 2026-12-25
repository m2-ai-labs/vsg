import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";

// ruleid: vsg-ai-key-public-env
const openai = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY });

// ruleid: vsg-ai-key-public-env
const key = process.env.EXPO_PUBLIC_ANTHROPIC_KEY;

// ruleid: vsg-ai-key-public-env
const viteKey = import.meta.env.VITE_OPENAI_API_KEY;

// ruleid: vsg-ai-dangerously-allow-browser
const browserClient = new OpenAI({ apiKey: "from-the-user-session", dangerouslyAllowBrowser: true });

// ruleid: vsg-ai-dangerously-allow-browser
const anthropic = new Anthropic({ apiKey: key, dangerouslyAllowBrowser: true });

// ok: vsg-ai-key-public-env
const serverOnly = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

// A public variable that names a model is not a key.
// ok: vsg-ai-key-public-env
const model = process.env.NEXT_PUBLIC_OPENAI_MODEL;

// ok: vsg-ai-key-public-env
const publicOther = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;

// ok: vsg-ai-dangerously-allow-browser
const serverClient = new OpenAI({ apiKey: process.env.OPENAI_API_KEY, dangerouslyAllowBrowser: false });
