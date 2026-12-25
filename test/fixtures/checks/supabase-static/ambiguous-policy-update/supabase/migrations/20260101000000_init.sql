create table public.profiles (id uuid primary key, role text default 'member', credits int default 0);
alter table public.profiles enable row level security;
create policy "update own" on public.profiles for update to authenticated using ((select auth.uid()) = id);
