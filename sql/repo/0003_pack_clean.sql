ALTER TABLE git_packs ADD COLUMN clean INTEGER NOT NULL DEFAULT 0;

UPDATE git_packs
SET clean = 1
WHERE state = 'active'
  AND inline_bytes IS NULL
  AND (SELECT COUNT(*) FROM git_packs WHERE state = 'active') = 1
  AND NOT EXISTS (
      SELECT 1 FROM git_refs
      WHERE name NOT LIKE 'refs/heads/%' AND name NOT LIKE 'refs/tags/%'
  )
  AND EXISTS (SELECT 1 FROM import_state WHERE id = 1 AND status = 'present');
