// The plans organizations subscribe to, and what each includes. Prices live
// in billing; this is only what the platform enforces or reports.
//
// null means unlimited. Some limits are enforced here (storage warnings,
// custom domains); others by the organization platform, which reads them
// from the internal API (users, boards, MFA, SSO).

export const PLAN_CODES = ["starter", "professional", "enterprise"] as const;
export type PlanCode = (typeof PLAN_CODES)[number];

export interface PlanLimits {
  /** Members of the organization (null = unlimited). */
  users: number | null;
  /** Boards and committees (null = unlimited). */
  boards: number | null;
  /** File storage. */
  storageBytes: number;
  /** Custom domains such as board.company.com (null = unlimited). */
  customDomains: number | null;
  /** How far back the organization can be restored. */
  backupRetentionDays: number;
  /** Members must use an authenticator app. */
  mfaRequired: boolean;
  /** Members sign in with the organization's own identity provider. */
  singleSignOn: boolean;
  /** The organization gets its own database server. */
  dedicatedDatabase: boolean;
}

export interface Plan {
  code: PlanCode;
  name: string;
  limits: PlanLimits;
}

const GB = 1024 ** 3;

export const PLANS: Record<PlanCode, Plan> = {
  starter: {
    code: "starter",
    name: "Starter",
    limits: {
      users: 15,
      boards: 1,
      storageBytes: 10 * GB,
      customDomains: 0,
      backupRetentionDays: 7,
      mfaRequired: false,
      singleSignOn: false,
      dedicatedDatabase: false,
    },
  },
  professional: {
    code: "professional",
    name: "Professional",
    limits: {
      users: 50,
      boards: null,
      storageBytes: 100 * GB,
      customDomains: 1,
      backupRetentionDays: 30,
      mfaRequired: true,
      singleSignOn: false,
      dedicatedDatabase: false,
    },
  },
  enterprise: {
    code: "enterprise",
    name: "Enterprise",
    limits: {
      users: null,
      boards: null,
      storageBytes: 1024 * GB,
      customDomains: null,
      backupRetentionDays: 35,
      mfaRequired: true,
      singleSignOn: true,
      dedicatedDatabase: true,
    },
  },
};

export const isPlanCode = (value: unknown): value is PlanCode =>
  typeof value === "string" && (PLAN_CODES as readonly string[]).includes(value);

/** Limits a contract may change for one organization. */
export const OVERRIDABLE_LIMITS = ["users", "boards", "storageBytes", "customDomains", "backupRetentionDays"] as const;
export type OverridableLimit = (typeof OVERRIDABLE_LIMITS)[number];
export type LimitOverrides = Partial<Pick<PlanLimits, OverridableLimit>>;

const NULLABLE: ReadonlySet<OverridableLimit> = new Set(["users", "boards", "customDomains"]);
const MAX: Record<OverridableLimit, number> = {
  users: 1_000_000,
  boards: 100_000,
  storageBytes: 1024 ** 5, // 1 PB
  customDomains: 1_000,
  backupRetentionDays: 3_650,
};

/**
 * Checks overrides from a request or the database. Returns the cleaned
 * overrides, or an error message. Unknown keys are rejected so a typo can't
 * silently do nothing.
 */
export function validateOverrides(input: unknown): { overrides: LimitOverrides } | { error: string } {
  if (input === null || input === undefined) return { overrides: {} };
  if (typeof input !== "object" || Array.isArray(input)) return { error: "Overrides must be an object." };
  const overrides: LimitOverrides = {};
  for (const [key, value] of Object.entries(input)) {
    if (!(OVERRIDABLE_LIMITS as readonly string[]).includes(key)) return { error: `"${key}" can't be overridden.` };
    const limit = key as OverridableLimit;
    if (value === null) {
      if (!NULLABLE.has(limit)) return { error: `${limit} can't be unlimited.` };
      overrides[limit] = null as never;
      continue;
    }
    if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > MAX[limit]) {
      return { error: `${limit} must be a whole number between 0 and ${MAX[limit]}.` };
    }
    overrides[limit] = value as never;
  }
  return { overrides };
}

/** The plan's limits with the organization's overrides applied. */
export function effectiveLimits(plan: PlanCode, overrides: LimitOverrides = {}): PlanLimits {
  return { ...PLANS[plan].limits, ...overrides };
}

/** What an organization's plan looks like in API responses. */
export function presentPlan(plan: PlanCode, rawOverrides: unknown) {
  const checked = validateOverrides(rawOverrides);
  const overrides = "overrides" in checked ? checked.overrides : {};
  return { code: plan, name: PLANS[plan].name, limits: effectiveLimits(plan, overrides), overrides };
}
export type PresentedPlan = ReturnType<typeof presentPlan>;
