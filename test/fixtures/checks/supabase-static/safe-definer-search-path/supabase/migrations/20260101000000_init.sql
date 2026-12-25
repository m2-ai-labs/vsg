create function public.a() returns int language sql security definer set search_path = '' as $$ select 1 $$;
create function public.b() returns int language sql security definer as $$ select 1 $$;
alter function public.b() set search_path = public, pg_temp;
create function public.c() returns int language sql as $$ select 1 $$;
