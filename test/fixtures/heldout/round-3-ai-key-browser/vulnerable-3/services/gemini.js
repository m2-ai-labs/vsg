const BASE = 'https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent';

export async function suggestRecipe(ingredients) {
  const res = await fetch(`${BASE}?key=${process.env.EXPO_PUBLIC_GEMINI_KEY}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ contents: [{ parts: [{ text: ingredients }] }] }),
  });
  return res.json();
}
