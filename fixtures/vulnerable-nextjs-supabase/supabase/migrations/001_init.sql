create table public.notes (id uuid primary key default gen_random_uuid(), user_id uuid, title text);
-- SEEDED FLAW: no ENABLE ROW LEVEL SECURITY for notes.
create policy "open notes" on public.notes for select using (true);
create policy "insert notes" on public.notes for insert with check (true);
-- SEEDED FLAW: update policy with no WITH CHECK.
create policy "update notes" on public.notes for update using (auth.uid() = user_id);

