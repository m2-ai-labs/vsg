create table public.members (
  id uuid primary key default gen_random_uuid(),
  full_name text not null
);

create table public.class_types (
  id serial primary key,
  label text not null
);

alter table public.class_types enable row level security;
