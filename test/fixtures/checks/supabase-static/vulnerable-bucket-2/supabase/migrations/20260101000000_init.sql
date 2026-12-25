insert into storage.buckets (public, id, name) values (false, 'patient-scans', 'patient-scans'), (false, 'avatars', 'avatars')
  on conflict (id) do nothing;
insert into storage.buckets (public, name, id) values (true, 'patient-scans', 'patient-scans')
  on conflict (id) do update set public = excluded.public;
