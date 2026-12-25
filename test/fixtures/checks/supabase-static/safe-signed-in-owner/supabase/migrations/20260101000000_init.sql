create table public.profiles (id uuid primary key, display_name text);
create table public.memberships (user_id uuid not null, org_id uuid not null);
create table public.projects (id uuid primary key, org_id uuid not null, name text);
alter table public.profiles enable row level security;
alter table public.memberships enable row level security;
alter table public.projects enable row level security;
create function public.my_orgs() returns setof uuid language sql stable security definer set search_path = ''
  as $$ select org_id from public.memberships where user_id = auth.uid() $$;
create policy "own profile" on public.profiles for select to authenticated using ((select auth.uid()) = id);
create policy "own memberships" on public.memberships for select to authenticated using (user_id = auth.uid());
create policy "org projects" on public.projects for select to authenticated using (org_id in (select public.my_orgs()));
