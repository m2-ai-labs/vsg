create table public.bookings (
  id bigserial primary key,
  member_id uuid not null references public.members (id),
  starts_at timestamptz not null
);
