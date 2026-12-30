ALTER TABLE firehose_meta ADD COLUMN total_bytes INTEGER NOT NULL DEFAULT 0;
UPDATE firehose_meta
SET total_bytes = (SELECT COALESCE(SUM(LENGTH(bytes)), 0) FROM firehose_frames)
WHERE id = 1;
