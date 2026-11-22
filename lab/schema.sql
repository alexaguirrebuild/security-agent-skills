-- Deliberately vulnerable schema for local practice only. Do not deploy.

create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  full_name text,
  role text not null default 'user',
  plan text not null default 'free',
  credits int not null default 0
);
alter table public.profiles enable row level security;
create policy "read own profile" on public.profiles for select using (auth.uid() = id);
-- Flaw 3: users may update their whole row, including role and plan.
create policy "update own profile" on public.profiles for update using (auth.uid() = id);

-- Flaw 1: RLS never enabled.
create table public.customers (
  id bigint generated always as identity primary key,
  email text not null,
  phone text,
  stripe_customer_id text
);

create table public.notes (
  id bigint generated always as identity primary key,
  owner uuid references auth.users not null default auth.uid(),
  body text not null
);
alter table public.notes enable row level security;
-- Flaw 2: everyone can read every note.
create policy "read notes" on public.notes for select using (true);
create policy "write own notes" on public.notes for insert with check (owner = auth.uid());

create table public.lessons (
  id bigint generated always as identity primary key,
  title text not null,
  video_url text not null,
  paid_only boolean not null default true
);
alter table public.lessons enable row level security;
-- Flaw 4: any signed-in user sees paid lessons; plan is never checked.
create policy "read lessons" on public.lessons for select to authenticated using (true);

-- Flaw 5: security definer function callable by anon.
create function public.grant_credits(target uuid, amount int)
returns void language sql security definer as $$
  update public.profiles set credits = credits + amount where id = target;
$$;
grant execute on function public.grant_credits(uuid, int) to anon, authenticated;

insert into public.customers (email, phone, stripe_customer_id) values
  ('lucia.marin.estudio@mail.lab', '+34 600 000 001', 'cus_LAB0001'),
  ('pablo.reyes.coach@mail.lab', '+34 600 000 002', 'cus_LAB0002');
insert into public.lessons (title, video_url) values
  ('Module 1', 'https://video.lab/m1'), ('Module 2', 'https://video.lab/m2');
