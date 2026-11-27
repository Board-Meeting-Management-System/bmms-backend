import type { FastifyInstance } from "fastify";

import { authenticate } from "../auth/authenticate.js";
import { requirePlatformAdmin } from "../auth/require-platform-admin.js";
import { PLAN_CODES, PLANS } from "./plan-catalog.js";
import { changeTenantPlan, PlanError } from "./plans.repository.js";

const admin = { onRequest: [authenticate, requirePlatformAdmin] };

export async function plansRoutes(app: FastifyInstance) {
  // The plan catalog: what each plan includes.
  app.get("/admin/plans", admin, async (_request, reply) => {
    reply.header("Cache-Control", "no-store");
    return { plans: PLAN_CODES.map((code) => PLANS[code]) };
  });

  // Changes an organization's plan and/or its contract overrides.
  app.put<{ Params: { tenantId: string }; Body: { plan: string; overrides?: Record<string, number | null> } }>(
    "/admin/tenants/:tenantId/plan",
    {
      ...admin,
      schema: {
        params: {
          type: "object",
          additionalProperties: false,
          required: ["tenantId"],
          properties: { tenantId: { type: "string", format: "uuid" } },
        },
        body: {
          type: "object",
          additionalProperties: false,
          required: ["plan"],
          properties: {
            plan: { type: "string", enum: [...PLAN_CODES] },
            overrides: { type: "object", additionalProperties: { type: ["integer", "null"] } },
          },
        },
      },
    },
    async (request, reply) => {
      reply.header("Cache-Control", "no-store");
      try {
        return await changeTenantPlan(
          request.params.tenantId,
          { id: request.authUser!.id, email: request.authUser!.email },
          request.body,
        );
      } catch (error) {
        if (error instanceof PlanError) {
          return reply.code(error.statusCode).send({ error: error.code, message: error.message });
        }
        throw error;
      }
    },
  );
}
