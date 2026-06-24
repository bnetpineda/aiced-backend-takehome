-- ===========================================================================
-- Tenant-scoped `notes` feature.
--
-- Unlike `documents` (which is intentionally open to any signed-in user in this
-- sandbox), `notes` is multi-tenant: a user may only read or create notes for
-- groups they belong to. That isolation is enforced entirely in the RLS
-- policies below — never in application code.
--
-- This file is re-runnable: `0001_init.sql` drops `notes` at the top, and we
-- guard our own objects so `pnpm db:reset` can re-apply cleanly.
-- ===========================================================================

create table notes (
  id         uuid primary key default gen_random_uuid(),
  group_id   uuid not null references groups(id) on delete cascade,
  author_id  uuid not null references users(id) on delete cascade,
  body       text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Same grant shape as `documents`: the policies (not the grant) decide which
-- rows a caller can actually touch.
grant select, insert on notes to authenticated;

-- ---------------------------------------------------------------------------
-- Row-Level Security
-- ---------------------------------------------------------------------------
alter table notes enable row level security;

-- Read: only notes belonging to a group the caller is a member of.
create policy "notes are visible to group members"
  on notes for select
  to authenticated
  using (
    exists (
      select 1
      from memberships m
      where m.group_id = notes.group_id
        and m.user_id  = auth.uid()
    )
  );

-- Create: only into a group the caller belongs to, and only as themselves.
-- The `auth.uid() = author_id` check stops a member from forging authorship.
create policy "group members can add notes"
  on notes for insert
  to authenticated
  with check (
    auth.uid() = author_id
    and exists (
      select 1
      from memberships m
      where m.group_id = notes.group_id
        and m.user_id  = auth.uid()
    )
  );
