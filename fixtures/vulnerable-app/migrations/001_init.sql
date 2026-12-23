create table profiles (id uuid primary key, user_id uuid, bio text);
alter table profiles disable row level security;
create policy "all" on profiles for select using (true);
