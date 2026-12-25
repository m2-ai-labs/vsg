create table public.api_logs (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users (id),
  request_body jsonb
);

create table public.api_usage (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users (id),
  calls int default 0
);

do $$
declare t text;
begin
  foreach t in array array['api_logs', 'api_usage'] loop
    execute format('alter table public.%I enable row level security', t);
  end loop;
end $$;
