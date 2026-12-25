do $$
declare
  target text;
begin
  foreach target in array array['projects', 'tasks'] loop
    execute format('alter table public.%I enable row level security', target);
  end loop;
end
$$;
