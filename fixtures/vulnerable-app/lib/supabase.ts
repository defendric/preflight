import { createClient } from "@supabase/supabase-js";
// BUG: service_role key shipped to the browser
export const admin = createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!);
