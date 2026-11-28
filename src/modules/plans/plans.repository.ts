import type { PoolClient } from "pg";

import { pool } from "../../db.js";
import { recordAudit, type AuditActor } from "../audit/audit.repository.js";
import { isPlanCode, presentPlan, validateOverrides, type LimitOverrides, type PlanCode, type PresentedPlan } from "./plan-catalog.js";

export class PlanError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "PlanError";
  }
}

/** The organization's plan with its effective limits, or null if it doesn't exist. */
export async function getTenantPlan(tenantId: string, client: Pick<PoolClient, "query"> = pool): Promise<PresentedPlan | null> {
  const result = await client.query<{ plan: PlanCode; overrides: unknown }>(
    `SELECT plan, plan_limit_overrides AS overrides FROM tenants WHERE id = $1`,
    [tenantId],
  );
  const row = result.rows[0];
  return row ? presentPlan(row.plan, row.overrides) : null;
}

/**
 * Moves an organization to another plan and/or sets its limit overrides.
 * Downgrades are allowed: what already exists stays (e.g. a custom domain
 * beyond the new limit), but the response lists what is now over the limit
 * so an administrator can follow up.
 */
export async function changeTenantPlan(
  tenantId: string,
  actor: AuditActor,
  input: { plan: unknown; overrides?: unknown },
): Promise<{ plan: PresentedPlan; overLimit: string[] }> {
  if (!isPlanCode(input.plan)) throw new PlanError(400, "INVALID_PLAN", "Choose Starter, Professional or Enterprise.");
  const checked = validateOverrides(input.overrides);
  if ("error" in checked) throw new PlanError(400, "INVALID_OVERRIDES", checked.error);
  const plan = input.plan;
  const overrides: LimitOverrides = checked.overrides;

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SET LOCAL lock_timeout = '3s'");
    const current = await client.query<{ name: string; plan: PlanCode; overrides: Record<string, unknown> }>(
      `SELECT name, plan, plan_limit_overrides AS overrides FROM tenants WHERE id = $1 FOR UPDATE`,
      [tenantId],
    );
    const tenant = current.rows[0];
    if (!tenant) throw new PlanError(404, "TENANT_NOT_FOUND", "Organization not found.");

    const unchanged = tenant.plan === plan && JSON.stringify(sorted(tenant.overrides)) === JSON.stringify(sorted(overrides));
    if (!unchanged) {
      await client.query(
        `UPDATE tenants
         SET plan = $2, plan_limit_overrides = $3::jsonb, plan_changed_at = now(), updated_at = now()
         WHERE id = $1`,
        [tenantId, plan, JSON.stringify(overrides)],
      );
      await recordAudit(
        {
          actor,
          action: "organization.plan_changed",
          tenantId,
          tenantName: tenant.name,
          metadata: {
            from: tenant.plan,
            to: plan,
            overrides: Object.keys(overrides).length ? JSON.stringify(overrides) : null,
          },
        },
        client,
      );
    }

    const presented = presentPlan(plan, overrides);
    const overLimit = await findOverLimit(client, tenantId, presented);
    await client.query("COMMIT");
    return { plan: presented, overLimit };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

/** What the organization already has beyond its plan's limits. */
async function findOverLimit(client: PoolClient, tenantId: string, plan: PresentedPlan): Promise<string[]> {
  const result = await client.query<{ storageBytes: string | null; customDomains: number }>(
    `SELECT
       (SELECT storage_bytes FROM tenant_usage WHERE tenant_id = $1) AS "storageBytes",
       (SELECT count(*)::int FROM tenant_domains WHERE tenant_id = $1 AND domain_type = 'custom') AS "customDomains"`,
    [tenantId],
  );
  const row = result.rows[0]!;
  const over: string[] = [];
  if (row.storageBytes !== null && Number(row.storageBytes) > plan.limits.storageBytes) over.push("STORAGE_OVER_LIMIT");
  if (plan.limits.customDomains !== null && row.customDomains > plan.limits.customDomains) over.push("CUSTOM_DOMAINS_OVER_LIMIT");
  return over;
}

function sorted(value: Record<string, unknown>) {
  return Object.fromEntries(Object.entries(value ?? {}).sort(([a], [b]) => a.localeCompare(b)));
}
