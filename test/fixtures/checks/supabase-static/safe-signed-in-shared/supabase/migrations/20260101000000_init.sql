create table public.countries (code text primary key, name text);
alter table public.countries enable row level security;
create policy "signed in read" on public.countries for select to authenticated using (auth.role() = 'authenticated');
