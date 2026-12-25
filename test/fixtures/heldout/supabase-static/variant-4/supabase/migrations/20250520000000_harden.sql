do $$
declare
  item record;
begin
  for item in
    select table_name
    from information_schema.tables
    where table_schema = 'public' and table_type = 'BASE TABLE'
  loop
    execute 'alter table public.' || quote_ident(item.table_name) || ' enable row level security';
  end loop;
end
$$;
