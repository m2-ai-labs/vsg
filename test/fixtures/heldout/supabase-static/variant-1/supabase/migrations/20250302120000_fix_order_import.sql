alter table public.orders add column if not exists note text;

ALTER TABLE public.orders DISABLE ROW LEVEL SECURITY;
