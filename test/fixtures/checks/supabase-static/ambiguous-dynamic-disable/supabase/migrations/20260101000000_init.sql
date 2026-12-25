create table public.cards (id int, pan text);
alter table public.cards enable row level security;
create function public.open_table(t text) returns void language plpgsql as $$
begin
  execute format('alter table public.%I disable row level security', t);
end $$;
