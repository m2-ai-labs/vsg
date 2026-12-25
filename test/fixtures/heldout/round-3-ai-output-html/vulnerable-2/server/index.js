import express from 'express';
import OpenAI from 'openai';

const app = express();
const openai = new OpenAI();
app.use(express.json());

app.post('/api/summarize', async (req, res) => {
  const completion = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    messages: [{ role: 'user', content: `Summarize as HTML:\n${req.body.transcript}` }],
  });
  res.json({ digest: completion.choices[0].message.content });
});

app.listen(3001);
