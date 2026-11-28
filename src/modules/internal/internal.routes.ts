import type { FastifyInstance } from "fastify";

import { resolveTenantByHostname } from "../domains/domain.repository.js";
import { getTenantPlan } from "../plans/plans.repository.js";
import { normalizeHostname } from "../domains/hostname.js";
import { acceptInvitationForIdentity, lookupInvitationForPlatform } from "../invitations/email-otp.service.js";
import { InvitationError } from "../invitations/invitation.db.js";
import { requireOrganizationPlatform } from "./service-auth.js";
import { activeTenantsWithDatabase, tenantDatabaseConnection, tenantStorageLocation } from "./tenant-resources.js";

// The internal API the organization platform's backend (Go) calls.
// Service-authenticated; never called from browsers. Contract:
// docs/CONTRACT.md in the bmms-organization repository.

const service = { onRequest: [requireOrganizationPlatform] };
const tenantParams = {
  type: "object",
  additionalProperties: false,
  required: ["tenantId"],
  properties: { tenantId: { type: "string", format: "uuid" } },
} as const;

export async function internalRoutes(app: FastifyInstance) {
  // Which organization a hostname belongs to. `ready` is true only when the
  // organization and its domain are active — serve the organization only
  // then. Registered-but-not-ready hosts still resolve, so /bmms-routing
  // can answer domain checks during provisioning. Unknown hosts: 404.
  app.get<{ Querystring: { hostname: string } }>(
    "/internal/v1/tenants/resolve",
    {
      ...service,
      schema: {
        querystring: {
          type: "object",
          additionalProperties: false,
          required: ["hostname"],
          properties: { hostname: { type: "string", maxLength: 260 } },
        },
      },
    },
    async (request, reply) => {
      const hostname = normalizeHostname(request.query.hostname);
      const tenant = hostname ? await resolveTenantByHostname(hostname, "registered") : null;
      if (!tenant) {
        return reply.code(404).send({ error: "TENANT_NOT_FOUND", message: "No organization is registered at this address." });
      }
      const plan = await getTenantPlan(tenant.tenantId);
      return {
        organizationId: tenant.tenantId,
        name: tenant.name,
        slug: tenant.slug,
        hostname: tenant.hostname,
        status: tenant.tenantStatus,
        domainStatus: tenant.domainStatus,
        ready: tenant.tenantStatus === "active" && tenant.domainStatus === "active",
        // What the organization's plan allows; the organization platform
        // enforces users, boards, MFA and single sign-on.
        plan: plan ? { code: plan.code, name: plan.name, limits: plan.limits } : null,
      };
    },
  );

  // Every active organization with a database: the organization platform
  // migrates them all when it starts or deploys, not on first use.
  app.get("/internal/v1/tenants", service, async () => ({ organizations: await activeTenantsWithDatabase() }));

  // Connection for the organization's own database, as its runtime role.
  app.get<{ Params: { tenantId: string } }>(
    "/internal/v1/tenants/:tenantId/database",
    { ...service, schema: { params: tenantParams } },
    async (request, reply) => {
      const connection = await tenantDatabaseConnection(request.params.tenantId);
      if (!connection) {
        return reply.code(404).send({ error: "TENANT_DATABASE_UNAVAILABLE", message: "No active database for this organization." });
      }
      return { database: connection };
    },
  );

  app.get<{ Params: { tenantId: string } }>(
    "/internal/v1/tenants/:tenantId/storage",
    { ...service, schema: { params: tenantParams } },
    async (request, reply) => {
      const location = await tenantStorageLocation(request.params.tenantId);
      if (!location) {
        return reply.code(404).send({ error: "TENANT_STORAGE_UNAVAILABLE", message: "No active storage for this organization." });
      }
      return { storage: location };
    },
  );

  // The secretary's invitation behind a link, with the full email, so the
  // organization platform can create the secretary's account (email already
  // verified here with the emailed code). Only for the organization the
  // platform resolved from the host: it must compare organizationId.
  app.post<{ Body: { token: string } }>(
    "/internal/v1/invitations/lookup",
    {
      ...service,
      schema: {
        body: {
          type: "object",
          additionalProperties: false,
          required: ["token"],
          properties: { token: { type: "string", pattern: "^[A-Za-z0-9_-]{43}$" } },
        },
      },
    },
    async (request, reply) => {
      reply.header("Cache-Control", "no-store");
      try {
        return { invitation: await lookupInvitationForPlatform(request.body.token) };
      } catch (error) {
        if (error instanceof InvitationError) {
          return reply.code(error.statusCode).send({ error: error.code, message: error.message });
        }
        throw error;
      }
    },
  );

  // The secretary accepts on the organization platform, signed in through
  // the organization realm. The platform verifies the token from its realm
  // and reports the identity; the control plane applies the invitation
  // rules and records who accepted. The platform then creates the member.
  app.post<{
    Body: {
      token: string;
      identity: { issuer: string; subject: string; email: string | null; emailVerified: boolean };
    };
  }>(
    "/internal/v1/invitations/accept",
    {
      ...service,
      schema: {
        body: {
          type: "object",
          additionalProperties: false,
          required: ["token", "identity"],
          properties: {
            token: { type: "string", pattern: "^[A-Za-z0-9_-]{43}$" },
            identity: {
              type: "object",
              additionalProperties: false,
              required: ["issuer", "subject", "email", "emailVerified"],
              properties: {
                issuer: { type: "string", minLength: 1, maxLength: 500 },
                subject: { type: "string", minLength: 1, maxLength: 255 },
                email: { type: ["string", "null"], maxLength: 254 },
                emailVerified: { type: "boolean" },
              },
            },
          },
        },
      },
    },
    async (request, reply) => {
      // Only identities from this organization's sign-in realm — its own
      // (org-<slug>) or the shared organization realm — never the admin
      // realm or another organization's.
      const shared = process.env.ORG_OIDC_ISSUER?.trim().replace(/\/+$/, "");
      const keycloak = process.env.ORG_KEYCLOAK_URL?.trim().replace(/\/+$/, "");
      if (!shared && !keycloak) {
        return reply.code(503).send({
          error: "ORG_REALM_NOT_CONFIGURED",
          message: "ORG_KEYCLOAK_URL (or ORG_OIDC_ISSUER) is not configured.",
        });
      }

      try {
        const invitation = await lookupInvitationForPlatform(request.body.token);
        const issuers = [shared, keycloak && `${keycloak}/realms/org-${invitation.organizationSlug}`].filter(Boolean);
        if (!issuers.includes(request.body.identity.issuer)) {
          return reply.code(403).send({
            error: "WRONG_IDENTITY_REALM",
            message: "The identity isn't from the organization's sign-in realm.",
          });
        }
        return await acceptInvitationForIdentity(request.body.token, request.body.identity);
      } catch (error) {
        if (error instanceof InvitationError) {
          return reply.code(error.statusCode).send({ error: error.code, message: error.message });
        }
        request.log.error({ event: "internal_accept_failed" }, "Invitation acceptance failed");
        return reply.code(503).send({ error: "INVITATION_SERVICE_UNAVAILABLE", message: "Try again shortly." });
      }
    },
  );
}
