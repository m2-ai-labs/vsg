// Next.js middleware: sends signed-out visitors to the sign-in page. Real authorization happens in each handler.
const PUBLIC_PREFIXES = ['/sign-in', '/help', '/api/webhooks'];

export function middleware(request, session) {
  const { pathname } = request;
  if (PUBLIC_PREFIXES.some((p) => pathname.startsWith(p))) return { next: true };
  return session ? { next: true } : { redirect: '/sign-in' };
}
