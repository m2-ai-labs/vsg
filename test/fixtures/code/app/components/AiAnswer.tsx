// PLANTED: model output rendered as raw HTML (vsg-ai-output-raw-html).
import OpenAI from "openai";

const openai = new OpenAI();

export default async function AiAnswer({ question }: { question: string }) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: question }] });
  const html = completion.choices[0].message.content ?? "";
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
