-- Fixture: exactly five problems, one per rule (RLS off, open policy, definer without search_path, view without security_invoker, public bucket).

-- (a) RLS is never enabled on this table
create table public.profiles (
  id uuid primary key,
  email text not null
);

create table public.notes (
  id uuid primary key,
  user_id uuid not null,
  body text
);
alter table public.notes enable row level security;

-- (b) unconditional policy for anonymous users on a table that is not declared public
create policy "notes are open" on public.notes
  for select to anon, authenticated
  using (true);

-- Declared public in vsg.config.json and SELECT-only: fine
create table public.plans (id int primary key, name text);
alter table public.plans enable row level security;
create policy "plans are public" on public.plans for select using (true);

-- (c) security definer without a fixed search_path
create or replace function public.touch_updated_at()
returns trigger
language plpgsql
security definer
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

-- (d) view without security_invoker
create view public.note_counts as
  select user_id, count(*) as total from public.notes group by user_id;

-- (e) public storage bucket
insert into storage.buckets (id, name, public)
values ('avatars', 'avatars', true);
