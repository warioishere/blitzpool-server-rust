-- Drops columns and two tables no query reads or writes:
--
-- * `pplns_group`: the finder bonus in sats (it is a ppm value) and the
--   hour-of-day reset (it is a timezone and an interval).
-- * `pplns_group_invitation`: the addressee of a directed invitation; every
--   invitation is an open link.
-- * `lastChangedAt` of the network-difficulty tracker, and `deletedAt` on three
--   tables whose rows are never soft-deleted.
-- * The two challenge tables, whose place `address_challenge` has.
--
-- IF EXISTS, so it also runs on a database that lacks one of them. A binary
-- one release older touches none of them. It does write `pplns_group.active`,
-- `pplns_group_invitation."inviteType"` and
-- `address_settings_entity."miscCoinbaseScriptData"`, which therefore stay.

ALTER TABLE pplns_group
  DROP COLUMN IF EXISTS "finderBonusSats",
  DROP COLUMN IF EXISTS "roundResetHourLocal";

ALTER TABLE pplns_group_invitation
  DROP COLUMN IF EXISTS address,
  DROP COLUMN IF EXISTS email;

ALTER TABLE network_difficulty_tracker_entity
  DROP COLUMN IF EXISTS "lastChangedAt",
  DROP COLUMN IF EXISTS "deletedAt";

ALTER TABLE address_settings_entity DROP COLUMN IF EXISTS "deletedAt";
ALTER TABLE best_difficulty_tracker_entity DROP COLUMN IF EXISTS "deletedAt";

DROP TABLE IF EXISTS pplns_ownership_challenge;
DROP TABLE IF EXISTS pplns_extranonce_challenge;
