import type { Principal, Permission } from "./principal.js";
import { isValidPermission, permissionForAction } from "./principal.js";

export interface AuthorizeInput {
  readonly principal: Principal;
  readonly tenantId: string;
  readonly action: Permission | string;
  readonly resourceTenantId?: string;
  readonly issuerId?: string;
  readonly signal?: AbortSignal;
}

export class Authorizer {
  authorize(input: AuthorizeInput): boolean {
    // Reject unknown actions
    const needed = permissionForAction(input.action);
    let perm: Permission | null = needed;
    if (!perm) {
      // If action is already a permission string, validate it
      if (isValidPermission(input.action)) perm = input.action as Permission;
      else return false;
    }

    // Unknown permissions in principal should have been rejected at creation, but defensively
    for (const p of input.principal.permissions) {
      if (!isValidPermission(p)) return false;
    }

    // Tenant isolation
    if (input.tenantId !== input.principal.tenantId) return false;
    if (
      input.resourceTenantId !== undefined &&
      input.resourceTenantId !== input.principal.tenantId
    )
      return false;

    // Server-controlled issuer permissions
    if (input.issuerId !== undefined) {
      const allowed = input.principal.allowedIssuers;
      if (!allowed || !allowed.includes(input.issuerId)) return false;
    }

    return input.principal.permissions.includes(perm);
  }

  hasPermission(principal: Principal, action: string): boolean {
    const perm = permissionForAction(action);
    if (!perm) {
      if (!isValidPermission(action)) return false;
      return principal.permissions.includes(action as Permission);
    }
    return principal.permissions.includes(perm);
  }
}

export interface AuthorizerPort {
  authorize(input: AuthorizeInput): Promise<boolean> | boolean;
}
