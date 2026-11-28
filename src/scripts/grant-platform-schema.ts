// One-off for organizations provisioned before the runtime role could
// create tables in schema bmms (the organization platform's migrations need
// it). Idempotent; safe to run again. New organizations get it while
// provisioning (migrate-tenant-database.ts).
//
// Run: npm run tenants:grant-platform-schema
import pg from "pg";

import { pool } from "../db.js";
import { provisioningPool } from "../modules/provisioning/provisioning.db.js";
import { getTenantResourceNames, quoteResourceIdentifier } from "../modules/provisioning/tenant-resource-names.js";

const tenants = await pool.query<{ id: string; name: string }>(
  `SELECT id, name FROM tenants WHERE status IN ('active', 'suspended') ORDER BY created_at`,
);

let done = 0;
for (const tenant of tenants.rows) {
  const names = getTenantResourceNames(tenant.id);
  const url = new URL(process.env.PROVISIONING_DATABASE_URL!);
  url.pathname = `/${names.database}`;
  const client = new pg.Client({ connectionString: url.toString(), application_name: "bmms-grant-platform-schema" });
  try {
    await client.connect();
    await client.query("BEGIN");
    await client.query(`SET LOCAL ROLE ${quoteResourceIdentifier(names.ownerRole)}`);
    await client.query(`GRANT USAGE, CREATE ON SCHEMA bmms TO ${quoteResourceIdentifier(names.runtimeRole)}`);
    await client.query("COMMIT");
    done += 1;
    console.log(`granted: ${tenant.name}`);
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    console.error(`skipped: ${tenant.name} (${(error as Error).message})`);
  } finally {
    await client.end().catch(() => {});
  }
}
console.log(`${done} of ${tenants.rowCount} organizations updated.`);
await pool.end();
await provisioningPool.end();
