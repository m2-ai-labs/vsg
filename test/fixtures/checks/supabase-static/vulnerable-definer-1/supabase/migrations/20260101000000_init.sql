create function public.get_secret(x int) returns text language sql security definer as $$ select 'x' $$;
