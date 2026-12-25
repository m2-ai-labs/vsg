create table public.contact_messages (id bigint generated always as identity primary key, email text, body text);
create table public.waitlist (id bigint generated always as identity primary key, email text unique);
alter table public.contact_messages enable row level security;
alter table public.waitlist enable row level security;
create policy "Anyone can submit" on public.contact_messages for insert to anon with check (true);
create policy "Anyone can join" on public.waitlist for insert with check (true);
