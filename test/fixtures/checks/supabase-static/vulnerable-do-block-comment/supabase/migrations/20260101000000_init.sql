create table public.cards (id int, pan text);
do $$ begin
  -- TODO: enable row level security later
  perform 1; /* row level security */
end $$;
