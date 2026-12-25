create table public.memberships (workspace_id uuid not null, user_id uuid not null);
create table public.invoices (id uuid primary key default gen_random_uuid(), workspace_id uuid not null, total int);
create table public.reviews (id serial primary key, user_id uuid not null, stars int);

do $$
begin
  execute 'alter table public.memberships enable row level security';
  execute format('alter table %I.%I enable row level security', 'public', 'invoices');
  execute 'alter table public.reviews enable row level security';
end $$;

create function public.is_member(ws uuid) returns boolean
language sql stable security definer set search_path = public
as $$ select exists (select 1 from memberships m where m.workspace_id = ws and m.user_id = auth.uid()) $$;

create policy "own membership" on public.memberships for select using (user_id = auth.uid());
create policy "members read" on public.invoices for select to authenticated using (public.is_member(workspace_id));
create policy "members delete" on public.invoices for delete to authenticated
  using (workspace_id in (select workspace_id from public.memberships where user_id = auth.uid()));
create policy "reviews are public" on public.reviews for select to authenticated using (true);
