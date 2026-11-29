import { NextResponse } from "next/server";
import { supabaseServer } from "../../../lib/supabase-server";
// SEEDED FLAW: POST handler with no auth check.
export async function POST(req: Request) {
  const body = await req.json();
  await supabaseServer.from("notes").insert({ title: body.title, user_id: body.user_id });
  return NextResponse.json({ ok: true });
}
export async function GET() {
  const { data } = await supabaseServer.from("notes").select("*");
  return NextResponse.json(data);
}

