import { prisma } from "../../../lib/db";
export async function POST(req: Request) {
  const body = await req.json();
  const user = await prisma.user.create({ data: body });
  return Response.json(user);
}
export async function DELETE(req: Request) {
  const { id } = await req.json();
  await prisma.user.delete({ where: { id } });
  return Response.json({ ok: true });
}
