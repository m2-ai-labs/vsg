create table public.profiles (id uuid primary key);
create table public.payment_methods (id uuid primary key, user_id uuid, card_last4 text);
