create or replace function public.add_credits(target uuid, amount int)
returns void
language plpgsql
security definer
as $$
begin
  perform 1;
end;
$$;
revoke execute on function public.add_credits(uuid, int) from public;
