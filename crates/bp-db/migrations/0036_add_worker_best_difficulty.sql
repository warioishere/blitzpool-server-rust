-- The highest accepted share of each worker over all its sessions, so a
-- worker's best outlives the session that found it.
--
-- Seeded from the session rows that still exist, or a connected worker would
-- show less than the best of its own session until it beats that. A reset
-- zeroes those rows too, so nothing a miner has reset comes back.
--
-- A binary one release older names its columns in every statement on this
-- table and leaves the default in place.

ALTER TABLE worker_shares_entity
  ADD COLUMN IF NOT EXISTS "bestDifficulty" double precision NOT NULL DEFAULT 0;

UPDATE worker_shares_entity AS w
SET "bestDifficulty" = c.best
FROM (
  SELECT address, "clientName", MAX("bestDifficulty") AS best
  FROM client_entity
  GROUP BY address, "clientName"
) AS c
WHERE w.address = c.address
  AND w."clientName" = c."clientName"
  AND w."bestDifficulty" < c.best;
