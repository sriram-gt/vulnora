import { createClient } from "@supabase/supabase-js";
// SEEDED FLAW: service-role key used in client-side code (bypasses RLS).
export const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!
);

