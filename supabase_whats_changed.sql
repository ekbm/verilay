-- Verilay: "What's changed in AI builders" entries (verilay_whats_changed.py, 7 Dec 2026). Run once in the Supabase SQL editor.
-- One row per entry: drafts (waiting for the admin), published (shown on /whats-changed) or skipped. Written and read only by
-- the Verilay server. Row-level security is ON with no policies, so the public (anon) key cannot read or write it.

create table if not exists whats_changed (
  id            bigint generated always as identity primary key,
  slug          text        not null unique,
  builders      text        not null default '',
  title         text        not null,
  label         text        not null default 'know',
  minutes       integer,
  changed       text        not null default '',
  matters       text        not null default '',
  affected      text        not null default '',
  steps         jsonb       not null default '[]'::jsonb,
  lesson        text        not null default '',
  quote         text        not null default '',
  meaning       text        not null default '',
  source_name   text        not null default '',
  source_url    text        not null default '',
  change_date   date,
  date_kind     text        not null default 'changed',
  status        text        not null default 'draft',
  origin        text        not null default '',
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  published_at  timestamptz
);

create index if not exists whats_changed_status_idx on whats_changed (status, change_date desc);

alter table whats_changed enable row level security;

-- Since 30 Oct 2026 Supabase no longer gives new tables to the API roles automatically: the server's key needs an
-- explicit grant (the anon and authenticated roles get nothing).
grant select, insert, update, delete on table whats_changed to service_role;
