-- ============================================================================
-- CHALAYI: products table, admin access and image upload rules
--
-- Run this ONCE in Supabase: Dashboard -> SQL Editor -> New query -> paste -> Run.
-- It is safe to run again; it only creates what is missing and refreshes rules.
--
-- BEFORE RUNNING: create your admin login in Supabase
--   Authentication -> Users -> Add user -> Create new user
--   Email: arehman9417@gmail.com, choose a strong password,
--   and tick "Auto Confirm User".
-- The last step of this script grants admin rights to that confirmed account only.
-- ============================================================================

-- 1. Admin list (kept in a private schema so it cannot be read or edited through the API)
create schema if not exists private;

create table if not exists private.admin_users (
  user_id uuid primary key references auth.users (id) on delete cascade,
  created_at timestamptz not null default now()
);
alter table private.admin_users enable row level security;
revoke all on private.admin_users from anon, authenticated;

create or replace function private.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from private.admin_users a where a.user_id = (select auth.uid())
  );
$$;

revoke all on function private.is_admin() from public;
grant usage on schema private to anon, authenticated;
grant execute on function private.is_admin() to anon, authenticated;

-- Lets the admin panel check whether the signed-in account is an admin
create or replace function public.am_i_admin()
returns boolean
language sql
stable
security invoker
set search_path = ''
as $$
  select private.is_admin();
$$;
revoke all on function public.am_i_admin() from public, anon;
grant execute on function public.am_i_admin() to authenticated;

-- 2. Products
create table if not exists public.products (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(trim(name)) between 1 and 200),
  description text not null default '' check (char_length(description) <= 5000),
  category text not null default 'Women' check (category in ('Women', 'Men', 'Kids')),
  retail_price numeric(12, 2) check (retail_price is null or retail_price >= 0),
  wholesale_price numeric(12, 2) check (wholesale_price is null or wholesale_price >= 0),
  stock integer not null default 0 check (stock >= 0),
  image_url text,
  image_path text,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists products_active_created_idx
  on public.products (is_active, created_at desc);

create or replace function private.set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists products_set_updated_at on public.products;
create trigger products_set_updated_at
  before update on public.products
  for each row execute function private.set_updated_at();

alter table public.products enable row level security;

grant select on public.products to anon, authenticated;
grant insert, update, delete on public.products to authenticated;

drop policy if exists "Public can view visible products" on public.products;
create policy "Public can view visible products"
  on public.products for select
  to anon, authenticated
  using (is_active or (select private.is_admin()));

drop policy if exists "Admins can add products" on public.products;
create policy "Admins can add products"
  on public.products for insert
  to authenticated
  with check ((select private.is_admin()));

drop policy if exists "Admins can edit products" on public.products;
create policy "Admins can edit products"
  on public.products for update
  to authenticated
  using ((select private.is_admin()))
  with check ((select private.is_admin()));

drop policy if exists "Admins can delete products" on public.products;
create policy "Admins can delete products"
  on public.products for delete
  to authenticated
  using ((select private.is_admin()));

-- 3. Product images in the existing "products" storage bucket
-- Make sure the bucket serves images publicly so the shop can show them.
-- Creates the bucket only if it does not exist; uploads are limited to images up to 5 MB.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('products', 'products', true, 5242880,
        array['image/jpeg', 'image/png', 'image/webp', 'image/gif'])
on conflict (id) do update
  set public = true,
      file_size_limit = excluded.file_size_limit,
      allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "Admins can view product images" on storage.objects;
create policy "Admins can view product images"
  on storage.objects for select
  to authenticated
  using (bucket_id = 'products' and (select private.is_admin()));

drop policy if exists "Admins can upload product images" on storage.objects;
create policy "Admins can upload product images"
  on storage.objects for insert
  to authenticated
  with check (bucket_id = 'products' and (select private.is_admin()));

drop policy if exists "Admins can replace product images" on storage.objects;
create policy "Admins can replace product images"
  on storage.objects for update
  to authenticated
  using (bucket_id = 'products' and (select private.is_admin()))
  with check (bucket_id = 'products' and (select private.is_admin()));

drop policy if exists "Admins can delete product images" on storage.objects;
create policy "Admins can delete product images"
  on storage.objects for delete
  to authenticated
  using (bucket_id = 'products' and (select private.is_admin()));

-- 4. Grant admin rights to the store owner's confirmed account
insert into private.admin_users (user_id)
select id from auth.users
where lower(email) = lower('arehman9417@gmail.com')
  and email_confirmed_at is not null
on conflict (user_id) do nothing;

-- Shows whether the admin account was found. If this returns 0 rows, create and
-- confirm the user (see the top of this file) and run the script again.
select u.email, 'admin access granted' as status
from private.admin_users a
join auth.users u on u.id = a.user_id;
