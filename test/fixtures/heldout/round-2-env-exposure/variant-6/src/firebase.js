import { initializeApp } from 'firebase/app';

export const app = initializeApp({
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY,
  databaseURL: import.meta.env.VITE_DATABASE_URL,
});
export const gated = import.meta.env.VITE_REQUIRE_PASSWORD === 'true';
