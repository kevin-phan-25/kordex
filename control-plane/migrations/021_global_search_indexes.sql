CREATE INDEX IF NOT EXISTS clusters_name_prefix_idx
    ON clusters (organization_id, lower(name) text_pattern_ops);
CREATE INDEX IF NOT EXISTS nodes_name_prefix_idx
    ON nodes (lower(name) text_pattern_ops);
CREATE INDEX IF NOT EXISTS campaigns_name_prefix_idx
    ON campaigns (organization_id, lower(spec->>'name') text_pattern_ops);
