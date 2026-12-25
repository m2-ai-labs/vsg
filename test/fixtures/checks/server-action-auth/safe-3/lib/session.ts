import { jwtVerify } from 'jose';
export async function decrypt(value?: string) {
  try {
    const { payload } = await jwtVerify(value ?? '', new TextEncoder().encode(process.env.SESSION_SECRET));
    return payload;
  } catch {
    return null;
  }
}
