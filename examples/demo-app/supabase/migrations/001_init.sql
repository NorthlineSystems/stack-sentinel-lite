-- demo: profiles is protected, orders is not
create table public.profiles (id uuid primary key, user_id uuid not null, name text);
alter table public.profiles enable row level security;

create table public.orders (id uuid primary key, user_id uuid not null, total_cents int not null);
