const endpoint = import.meta.env.VITE_API_BASE ?? 'https://mail.example.com';

export const sendMail = async (body: string): Promise<boolean> => {
  const response = await fetch(`${endpoint}/send`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ body, password: import.meta.env.VITE_SMTP_PASSWORD }),
  });
  return response.ok;
};
