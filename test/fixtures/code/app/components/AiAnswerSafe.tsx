// SAFE: model output rendered as text.
import OpenAI from "openai";

const openai = new OpenAI();

export default async function AiAnswerSafe({ question }: { question: string }) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: question }] });
  return <div>{completion.choices[0].message.content}</div>;
}
