import type { ReactNode } from 'react';
import { signOut } from '@/app/session-actions';

export const metadata = { title: 'Clinic Booking' };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header>
          <a href="/">Clinic Booking</a>
          <a href="/my/appointments">My appointments</a>
          <form action={signOut}>
            <button type="submit">Sign out</button>
          </form>
        </header>
        <main>{children}</main>
      </body>
    </html>
  );
}
