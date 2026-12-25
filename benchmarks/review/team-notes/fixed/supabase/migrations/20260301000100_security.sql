alter table public.profiles enable row level security;
alter table public.workspaces enable row level security;
alter table public.workspace_members enable row level security;
alter table public.invites enable row level security;
alter table public.notes enable row level security;
alter table public.attachments enable row level security;
alter table public.stripe_events enable row level security;

revoke update on public.profiles from anon, authenticated;
grant update (display_name) on public.profiles to authenticated;

revoke select on public.workspaces from anon, authenticated;
grant select (id, name, plan, ai_credits, created_at) on public.workspaces to authenticated;

revoke update on public.notes from anon, authenticated;
grant update (title, body, updated_at) on public.notes to authenticated;

create policy "Read own and teammate profiles"
  on public.profiles for select
  to authenticated
  using (id = (select auth.uid()) or public.shares_workspace(id));

create policy "Update own profile"
  on public.profiles for update
  to authenticated
  using (id = (select auth.uid()))
  with check (id = (select auth.uid()));

create policy "Members read their workspaces"
  on public.workspaces for select
  to authenticated
  using (public.workspace_role(id) is not null);

create policy "Members read the member list"
  on public.workspace_members for select
  to authenticated
  using (public.workspace_role(workspace_id) is not null);

create policy "Managers read invites"
  on public.invites for select
  to authenticated
  using (public.workspace_role(workspace_id) in ('owner', 'admin'));

create policy "Members read notes"
  on public.notes for select
  to authenticated
  using (public.workspace_role(workspace_id) is not null);

create policy "Members write notes"
  on public.notes for insert
  to authenticated
  with check (public.workspace_role(workspace_id) is not null and author_id = (select auth.uid()));

create policy "Members edit notes"
  on public.notes for update
  to authenticated
  using (public.workspace_role(workspace_id) is not null)
  with check (public.workspace_role(workspace_id) is not null);

create policy "Authors and managers delete notes"
  on public.notes for delete
  to authenticated
  using (
    public.workspace_role(workspace_id) in ('owner', 'admin')
    or (author_id = (select auth.uid()) and public.workspace_role(workspace_id) is not null)
  );

create policy "Members read attachments"
  on public.attachments for select
  to authenticated
  using (public.workspace_role(workspace_id) is not null);

create policy "Members add attachments"
  on public.attachments for insert
  to authenticated
  with check (
    public.workspace_role(workspace_id) is not null
    and uploaded_by = (select auth.uid())
    and path like workspace_id::text || '/' || note_id::text || '/%'
    and exists (
      select 1 from public.notes n
      where n.id = attachments.note_id and n.workspace_id = attachments.workspace_id
    )
  );

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'attachments',
  'attachments',
  false,
  5242880,
  array['image/png', 'image/jpeg', 'application/pdf', 'text/plain']
);

create policy "Members read workspace files"
  on storage.objects for select
  to authenticated
  using (
    bucket_id = 'attachments'
    and exists (
      select 1 from public.workspace_members m
      where m.user_id = (select auth.uid())
        and m.workspace_id::text = (storage.foldername(objects.name))[1]
    )
  );

create policy "Members upload workspace files"
  on storage.objects for insert
  to authenticated
  with check (
    bucket_id = 'attachments'
    and exists (
      select 1 from public.workspace_members m
      where m.user_id = (select auth.uid())
        and m.workspace_id::text = (storage.foldername(objects.name))[1]
    )
  );
