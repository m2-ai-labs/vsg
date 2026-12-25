do $$ begin
  alter table public.profiles enable row level security;
exception when others then null;
end $$;
