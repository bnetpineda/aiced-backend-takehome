import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { createUserClient } from "@/lib/supabase";

/**
 * Notes are tenant-scoped: the `notes` RLS policies (see 0002_notes.sql) only
 * expose rows for groups the caller belongs to. Like the documents route, we
 * use the caller's session (anon key + their JWT) and let the database — not
 * application code — decide what is visible and writable.
 */

/**
 * GET /api/notes
 * Returns the notes the caller is allowed to see (RLS does the filtering).
 */
export async function GET(req: NextRequest) {
  const supabase = createUserClient(req);

  const { data, error } = await supabase
    .from("notes")
    .select("id, group_id, author_id, body, created_at, updated_at");

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }

  return NextResponse.json({ notes: data });
}

const CreateNote = z.object({
  group_id: z.string().uuid(),
  body: z.string().trim().min(1, "body is required").max(10_000),
});

/**
 * The caller's identity in this sandbox is the JWT `sub` claim — the same value
 * RLS reads via `auth.uid()`. We stamp `author_id` from the token (not the
 * request body) so authorship can't be spoofed. The signature is verified by
 * the database/PostgREST layer on the insert, and the `author_id = auth.uid()`
 * RLS check is the backstop, so reading `sub` here is safe.
 */
function callerId(req: NextRequest): string | null {
  const token = (req.headers.get("authorization") ?? "").replace(/^Bearer\s+/i, "");
  const payload = token.split(".")[1];
  if (!payload) return null;
  try {
    const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    return typeof claims.sub === "string" ? claims.sub : null;
  } catch {
    return null;
  }
}

/**
 * POST /api/notes
 * Creates a note in a group the caller belongs to. `author_id` comes from the
 * caller's token, never the request body; the RLS `with check` rejects writes
 * into groups the caller isn't a member of (and forged authorship).
 */
export async function POST(req: NextRequest) {
  const supabase = createUserClient(req);

  const authorId = callerId(req);
  if (!authorId) {
    return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  }

  let json: unknown;
  try {
    json = await req.json();
  } catch {
    return NextResponse.json({ error: "invalid JSON body" }, { status: 400 });
  }

  const parsed = CreateNote.safeParse(json);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "invalid input", issues: parsed.error.flatten() },
      { status: 400 }
    );
  }

  const { data, error } = await supabase
    .from("notes")
    .insert({
      group_id: parsed.data.group_id,
      author_id: authorId,
      body: parsed.data.body,
    })
    .select("id, group_id, author_id, body, created_at, updated_at")
    .single();

  if (error) {
    // RLS rejection (not a member of the group) surfaces as a 42501/PGRST error.
    // Treat the create as forbidden rather than a server fault.
    return NextResponse.json({ error: error.message }, { status: 403 });
  }

  return NextResponse.json({ note: data }, { status: 201 });
}
