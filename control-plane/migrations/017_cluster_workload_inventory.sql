ALTER TABLE clusters
    ADD COLUMN IF NOT EXISTS workload_inventory jsonb,
    ADD COLUMN IF NOT EXISTS workload_inventory_observed_at timestamptz,
    ADD CONSTRAINT clusters_workload_inventory_object
        CHECK (workload_inventory IS NULL OR jsonb_typeof(workload_inventory) = 'object');
