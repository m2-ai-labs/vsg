import OpenAI from 'openai';

const client = new OpenAI();

export async function ask(question: string, box: HTMLElement) {
  const completion = await client.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: question }] });
  box.innerHTML = completion.choices[0].message.content ?? '';
}
