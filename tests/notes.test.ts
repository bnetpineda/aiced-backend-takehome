import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { asUser, asOwner, pool, ALICE, BOB, CAROL, ACME, GLOBEX } from "./helpers";

// Proves the `notes` feature is tenant-isolated via RLS (0002_notes.sql).
//
// Seed committed notes for BOTH groups with asOwner (bypasses RLS), then make
// assertions with asUser (RLS enforced, rolled back). Seeded users:
//   ALICE = Acme, BOB = Globex, CAROL = both.

describe("notes — tenant isolation", () => {
  beforeAll(async () => {
    await asOwner("delete from notes");
    await asOwner(
      "insert into notes (group_id, author_id, body) values ($1, $2, $3)",
      [ACME, ALICE, "Acme private note"]
    );
    await asOwner(
      "insert into notes (group_id, author_id, body) values ($1, $2, $3)",
      [GLOBEX, BOB, "Globex private note"]
    );
  });

  afterAll(async () => {
    await asOwner("delete from notes");
    await pool.end();
  });

  it("a member sees only their own group's notes", async () => {
    const aliceGroups = await asUser(ALICE, async (q) =>
      (await q("select distinct group_id from notes")).rows.map((r) => r.group_id)
    );
    expect(aliceGroups).toEqual([ACME]); // Acme only — never Globex

    const bobGroups = await asUser(BOB, async (q) =>
      (await q("select distinct group_id from notes")).rows.map((r) => r.group_id)
    );
    expect(bobGroups).toEqual([GLOBEX]); // Globex only — never Acme
  });

  it("a member of both groups sees both groups' notes", async () => {
    const carolGroups = await asUser(CAROL, async (q) =>
      (await q("select distinct group_id from notes order by group_id")).rows.map(
        (r) => r.group_id
      )
    );
    expect(carolGroups.sort()).toEqual([ACME, GLOBEX].sort());
  });

  it("a user cannot read another group's note by id", async () => {
    const globexNoteId = (
      await asOwner("select id from notes where group_id = $1", [GLOBEX])
    ).rows[0].id;

    const rows = await asUser(ALICE, async (q) =>
      (await q("select id from notes where id = $1", [globexNoteId])).rows
    );
    expect(rows).toHaveLength(0); // RLS hides it even with the exact id
  });

  it("a user cannot insert a note into a group they don't belong to", async () => {
    await expect(
      asUser(ALICE, async (q) => {
        await q(
          "insert into notes (group_id, author_id, body) values ($1, $2, $3)",
          [GLOBEX, ALICE, "smuggled into Globex"]
        );
      })
    ).rejects.toThrow(); // RLS with-check violation

    // And nothing was actually written.
    const count = (
      await asOwner("select count(*)::int as n from notes where body = $1", [
        "smuggled into Globex",
      ])
    ).rows[0].n;
    expect(count).toBe(0);
  });

  it("a user cannot forge authorship as another user", async () => {
    await expect(
      asUser(ALICE, async (q) => {
        await q(
          "insert into notes (group_id, author_id, body) values ($1, $2, $3)",
          [ACME, BOB, "pretending to be bob"]
        );
      })
    ).rejects.toThrow(); // author_id = auth.uid() with-check violation
  });

  it("a user can insert a note into their own group", async () => {
    const inserted = await asUser(ALICE, async (q) =>
      (
        await q(
          "insert into notes (group_id, author_id, body) values ($1, $2, $3) returning id, group_id",
          [ACME, ALICE, "alice's legit note"]
        )
      ).rows
    );
    expect(inserted).toHaveLength(1);
    expect(inserted[0].group_id).toBe(ACME);
  });
});
