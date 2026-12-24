import { createClient } from "@supabase/supabase-js";
import { getSession } from "../../../lib/auth";

const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

export async function POST(req: Request) {
  const session = await getSession(req);
  if (!session?.isAdmin) return new Response("Forbidden", { status: 403 });
  const { data } = await admin.from("profiles").select("id");
  return Response.json(data);
}
