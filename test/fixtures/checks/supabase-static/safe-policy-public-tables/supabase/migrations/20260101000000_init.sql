create table public.reviews (id uuid primary key, user_id uuid, body text);
alter table public.reviews enable row level security;
create policy "anyone reads reviews" on public.reviews for select using (true);
