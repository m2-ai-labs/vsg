create table public.audit_events (id bigint generated always as identity primary key, user_id uuid, detail text);

create table public.accounts_wallet (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null,
  nickname text,
  credits int not null default 0
);
alter table public.accounts_wallet enable row level security;
create policy "read own" on public.accounts_wallet for select using (auth.uid() = user_id);
create policy "update own" on public.accounts_wallet for update using (auth.uid() = user_id);

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'authenticator') then
    alter table public.audit_events enable row level security;
  end if;
end $$;
