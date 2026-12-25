do $$
begin
  if exists (select 1 from pg_roles where rolname = 'authenticator') then
    execute 'alter table public.boards enable row level security';
  end if;
end
$$;
