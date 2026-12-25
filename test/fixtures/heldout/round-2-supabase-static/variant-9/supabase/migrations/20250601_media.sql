create table public.albums (id uuid primary key default gen_random_uuid(), org_id uuid not null, title text);
alter table public.albums enable row level security;
create policy "org access" on public.albums for select to authenticated using (public.can_view_org(org_id));

insert into storage.buckets (id, name, public) values ('media', 'media', true);

create view public.subscriber_overview as
  select id, email from public.legacy_subscribers;
