create table public.tickets (id uuid primary key, org_id uuid not null, subject text);
alter table public.tickets enable row level security;
create policy "members" on public.tickets for select to authenticated using (public.is_member(org_id));
