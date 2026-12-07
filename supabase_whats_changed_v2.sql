-- Verilay "AI updates": two fields for in-depth entries (7 Dec 2026). Run once in the Supabase SQL editor, after
-- supabase_whats_changed.sql. Adds a short quote from the source and a "What this means" explanation. Safe to run twice.

alter table whats_changed add column if not exists quote text not null default '';
alter table whats_changed add column if not exists meaning text not null default '';
