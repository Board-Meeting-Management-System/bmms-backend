-- Each organization's plan (Starter / Professional / Enterprise). Limits come
-- from the plan catalog in code (src/modules/plans/plan-catalog.ts); a
-- contract may override some of them per organization.
ALTER TABLE tenants
    ADD COLUMN plan TEXT NOT NULL DEFAULT 'starter'
        CHECK (plan IN ('starter', 'professional', 'enterprise')),
    ADD COLUMN plan_limit_overrides JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(plan_limit_overrides) = 'object'),
    ADD COLUMN plan_changed_at TIMESTAMPTZ;

CREATE INDEX tenants_plan_idx ON tenants (plan);
