import { createClient } from "@supabase/supabase-js";

// demo mistake: the service-role key is read from a NEXT_PUBLIC_ variable
export const admin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!
);
