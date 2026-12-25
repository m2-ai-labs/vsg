create table public.plants (id serial primary key, common_name text, price_cents int);
create table public.gardens (id uuid primary key default gen_random_uuid(), owner_id uuid not null, name text);
create table public.waitlist (id serial primary key, email text not null);
