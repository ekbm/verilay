-- Verilay MCP access links (verilay_mcp.py, 11 Dec 2026). Run once in the Supabase SQL editor.
-- One row per person who asked for access: requested, active (has a personal link) or off. Only a hash of the link's
-- secret is stored. Written and read only by the Verilay server: row-level security is ON with no policies, so the
-- public (anon) key cannot read or write it.

create table if not exists mcp_links (
  id               bigint generated always as identity primary key,
  email            text        not null,
  builder          text        not null default 'other',
  interests        text        not null default '',
  status           text        not null default 'requested',
  token_hash       text unique,
  monthly_limit    integer     not null default 5,
  month            text        not null default '',
  used             integer     not null default 0,
  agreed_terms_at  timestamptz,
  created_at       timestamptz not null default now(),
  approved_at      timestamptz,
  last_used_at     timestamptz
);

create index if not exists mcp_links_status_idx on mcp_links (status, created_at desc);

alter table mcp_links enable row level security;

-- Since 30 Oct 2026 Supabase no longer gives new tables to the API roles automatically: the server's key needs an
-- explicit grant (the anon and authenticated roles get nothing).
grant select, insert, update, delete on table mcp_links to service_role;
