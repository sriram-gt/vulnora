import { NextResponse } from "next/server";
import { supabaseServer } from "../../../lib/supabase-server";
import { createClient } from "@supabase/supabase-js";
export async function POST(req: Request) {
  const auth = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);
  const { data: { user } } = await auth.auth.getUser();
  if (!user) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const body = await req.json();
  await supabaseServer.from("notes").insert({ title: body.title, user_id: user.id });
  return NextResponse.json({ ok: true });
}
export async function GET() {
  return NextResponse.json([]);
}

