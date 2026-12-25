create table public.documents (id uuid primary key, team_id uuid not null, body text);
alter table public.documents enable row level security;
create policy "members" on public.documents for all
  using ((select auth.uid()) is not null) with check (auth.role() = 'authenticated'::text);
