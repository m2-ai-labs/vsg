create schema private;
create function private.rotate() returns void language sql security definer as $$ select 1 $$;
create function public.purge(days int) returns void language sql security definer as $$ select 1 $$;
revoke all on function public.purge(int) from public, anon, authenticated;
