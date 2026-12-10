export type Permission =
  | "credentials:issue"
  | "credentials:verify"
  | "credentials:read"
  | "credentials:correct"
  | "credentials:revoke";

export const ALL_PERMISSIONS: readonly Permission[] = [
  "credentials:issue",
  "credentials:verify",
  "credentials:read",
  "credentials:correct",
  "credentials:revoke",
];

export function isValidPermission(p: string): p is Permission {
  return (ALL_PERMISSIONS as readonly string[]).includes(p);
}

export interface Principal {
  readonly subject: string;
  readonly tenantId: string;
  readonly permissions: readonly Permission[];
  readonly allowedIssuers?: readonly string[];
}

export function permissionForAction(action: string): Permission | null {
  switch (action) {
    case "issue":
      return "credentials:issue";
    case "verify":
      return "credentials:verify";
    case "read":
      return "credentials:read";
    case "correct":
      return "credentials:correct";
    case "revoke":
      return "credentials:revoke";
    default:
      return null;
  }
}
