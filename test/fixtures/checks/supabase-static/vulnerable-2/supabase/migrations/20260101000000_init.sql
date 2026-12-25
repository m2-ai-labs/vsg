create table workouts (id bigint generated always as identity primary key, user_id uuid not null, notes text);
alter table workouts enable row level security;
