"use server";
import { supabaseServer } from "../../lib/supabase-server";
// SEEDED FLAW: no auth check, no ownership check — any caller can delete any note.
export async function deleteNote(id: string) {
  await supabaseServer.from("notes").delete().eq("id", id);
  return { ok: true };
}
export async function createNote(title: string) {
  await supabaseServer.from("notes").insert({ title, user_id: "anyone" });
  return { ok: true };
}

