create table public.notes (id uuid primary key default gen_random_uuid(), user_id uuid, title text);
alter table public.notes enable row level security;
create policy "owners read own notes" on public.notes for select using (auth.uid() = user_id);
create policy "owners insert own notes" on public.notes for insert with check (auth.uid() = user_id);
create policy "owners update own notes" on public.notes for update using (auth.uid() = user_id) with check (auth.uid() = user_id);

