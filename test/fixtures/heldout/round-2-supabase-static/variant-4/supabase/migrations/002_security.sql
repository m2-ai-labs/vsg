do $$
declare
  tbl text;
begin
  for tbl in
    select tablename from pg_tables where schemaname = 'public'
  loop
    execute format('alter table public.%I enable row level security', tbl);
  end loop;
end
$$;

create policy "catalog is public" on public.plants for select to anon, authenticated using (true);
create policy "own gardens" on public.gardens for all to authenticated
  using ((select auth.uid()) = owner_id) with check ((select auth.uid()) = owner_id);
create policy "join waitlist" on public.waitlist for insert to anon with check (true);
