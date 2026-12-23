import { getSession } from "../../../lib/auth";
export async function POST(req: Request) {
  const session = await getSession(req);
  if (!session) return new Response("Unauthorized", { status: 401 });
  return Response.json({ ok: true });
}
