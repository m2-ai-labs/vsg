create table public.recipes (
  id uuid primary key default gen_random_uuid(),
  title text not null
);
alter table public.recipes enable row level security;

create table public.profiles (
  id uuid primary key,
  email text not null
);
