# NOTES

## RLS approach

Tenant isolation for `notes` lives entirely in the database, not in application
code. The `notes` table has RLS enabled with two policies for the `authenticated`
role. The **SELECT** policy uses an `EXISTS` subquery against `memberships`
matched on `auth.uid()`, so a caller only sees rows whose `group_id` is one they
belong to. The **INSERT** policy applies the same membership check in its
`WITH CHECK`, plus `auth.uid() = author_id` so a member can't forge a note as
another user. Because the rules are in the policy, the API route never filters by
tenant: `GET /api/notes` just `select`s and trusts RLS, and `POST` stamps
`author_id` from the caller's JWT `sub` claim (the same identity RLS reads via
`auth.uid()`, since this sandbox models users via the `users` table rather than
GoTrue `auth.users`), validates the body with `zod` (400 on bad input), and lets
the `WITH CHECK` reject cross-tenant writes and forged authorship (mapped to
403). I mirrored the existing `documents` route/client pattern and kept the
service-role key out of request handlers. The test suite (`tests/notes.test.ts`)
proves isolation both ways — read and insert — using the `asUser`/`asOwner`
harness against seeded Acme/Globex data, including a member-of-both (Carol) case
and an authorship-forgery case.

## How I used AI

I used **Claude Code** (Opus) throughout. It explored the repo to learn the
existing `documents` migration, route, Supabase client, and Vitest harness, then
generated `0002_notes.sql`, `app/api/notes/route.ts`, and `tests/notes.test.ts`
in that same style. It also drove the local **Docker Supabase** stack
(`supabase start`), applied migrations via `db:reset`, and ran the Vitest suite
to verify tenant isolation. Finally, it used the **Playwright MCP** to test the
`notes` API end-to-end in a real browser against the running app: navigating to
the app, issuing authenticated `GET`/`POST /api/notes` calls as different
tenants, and confirming the live behavior (own-group reads/writes succeed,
cross-tenant reads are filtered out and cross-tenant writes return 403, and
invalid input returns 400). I reviewed every change — especially the RLS policy
logic and the author-id guard — rather than accepting output blindly.
