-- Fixture: the vulnerable variant with every problem fixed. No findings expected.

create table public.profiles (
  id uuid primary key,
  email text not null
);
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for select to authenticated using ((select auth.uid()) = id);

create table public.notes (
  id uuid primary key,
  user_id uuid not null,
  body text
);
alter table public.notes enable row level security;
create policy "notes are private" on public.notes
  for select to authenticated
  using ((select auth.uid()) = user_id);

create table public.plans (id int primary key, name text);
alter table public.plans enable row level security;
create policy "plans are public" on public.plans for select using (true);

create or replace function public.touch_updated_at()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

create view public.note_counts with (security_invoker = true) as
  select user_id, count(*) as total from public.notes group by user_id;

insert into storage.buckets (id, name, public)
values ('avatars', 'avatars', false);
