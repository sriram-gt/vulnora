"use server";
import { supabaseServer } from "../../lib/supabase-server";
import { createClient } from "@supabase/supabase-js";
export async function deleteNote(id: string) {
  const auth = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);
  const { data: { user } } = await auth.auth.getUser();
  if (!user) throw new Error("unauthorized");
  await supabaseServer.from("notes").delete().eq("id", id).eq("user_id", user.id);
  return { ok: true };
}

