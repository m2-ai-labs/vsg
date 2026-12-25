create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  display_name text
);
alter table public.profiles enable row level security;

create policy "profiles are visible" on public.profiles for select using (true);

create policy "profiles are editable" on public.profiles
  as permissive for update
  to authenticated, anon
  using ( (true) );

create table public.team_documents (
  id uuid primary key default gen_random_uuid(),
  team_id uuid not null,
  body text
);
alter table public.team_documents enable row level security;

create policy "members read documents" on public.team_documents
  for select to authenticated
  using ((select auth.uid()) is not null);

create or replace function public.get_document(doc_id uuid)
returns text
language sql
security definer
as $$ select body from team_documents where id = doc_id $$;
