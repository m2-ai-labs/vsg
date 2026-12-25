import DOMPurify from "isomorphic-dompurify";
import OpenAI from "openai";
import Anthropic from "@anthropic-ai/sdk";
import { generateText } from "ai";

const openai = new OpenAI();
const anthropic = new Anthropic();

export async function OpenAiReply({ prompt }: { prompt: string }) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: prompt }] });
  const html = completion.choices[0].message.content ?? "";
  // ruleid: vsg-ai-output-raw-html
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

export async function ClaudeReply({ prompt }: { prompt: string }) {
  const message = await anthropic.messages.create({ model: "claude", max_tokens: 100, messages: [{ role: "user", content: prompt }] });
  const first = message.content[0];
  // ruleid: vsg-ai-output-raw-html
  return <article dangerouslySetInnerHTML={{ __html: first.text }} />;
}

export async function SdkReply({ prompt }: { prompt: string }) {
  const { text } = await generateText({ model: "x" as never, prompt });
  // ruleid: vsg-ai-output-raw-html
  return <p dangerouslySetInnerHTML={{ __html: text }} />;
}

export async function SafeSanitized({ prompt }: { prompt: string }) {
  const { text } = await generateText({ model: "x" as never, prompt });
  // ok: vsg-ai-output-raw-html
  return <p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(text) }} />;
}

export async function SafeAsText({ prompt }: { prompt: string }) {
  const { text } = await generateText({ model: "x" as never, prompt });
  // ok: vsg-ai-output-raw-html
  return <p>{text}</p>;
}

// Static markup that has nothing to do with a model is not a finding.
export function SafeStatic() {
  const banner = "<b>Welcome</b>";
  // ok: vsg-ai-output-raw-html
  return <div dangerouslySetInnerHTML={{ __html: banner }} />;
}
