insert into storage.buckets (id, name, public) values ('receipts', 'receipts', false), ('exports', 'exports', true);
update storage.buckets set public = false where id = 'exports';
insert into storage.buckets (id, name, public) values ('receipts', 'receipts', true) on conflict (id) do nothing;
