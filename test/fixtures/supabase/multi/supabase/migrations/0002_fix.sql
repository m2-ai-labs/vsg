alter table public.orders enable row level security;
drop policy "everyone" on public.invites;
create policy "own invites" on public.invites for select to authenticated using (email = (select auth.jwt() ->> 'email'));
alter function public.rotate() set search_path = '';
alter view public.order_totals set (security_invoker = on);
