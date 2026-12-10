/** OpenAPI 3.1 description of the secured API for a given service role. */
export type ServiceRole = "issuer" | "verifier" | "combined";

const errorSchema = {
  type: "object",
  required: ["error"],
  properties: {
    error: {
      type: "object",
      required: ["code"],
      properties: {
        code: { type: "string" },
        message: { type: "string" },
        requestId: { type: "string" },
      },
    },
  },
} as const;

function errorResponse(description: string) {
  return {
    description,
    headers: {
      "Cache-Control": { schema: { type: "string", const: "no-store" } },
    },
    content: {
      "application/json": { schema: { $ref: "#/components/schemas/Error" } },
    },
  };
}

const outcome = (values: readonly string[], description: string) => ({
  type: "string",
  enum: values,
  description,
});

export const verificationResultSchema = {
  type: "object",
  additionalProperties: false,
  description:
    "Independent outcomes of a completed verification. There is no overall verified flag. " +
    "A 200 response means only that the verifier evaluated the credential under the tenant policy; " +
    "it does not mean the credential is trustworthy or that its contribution claims are true.",
  required: [
    "proof",
    "issuerAuthorization",
    "status",
    "issuerTrust",
    "presenterIdentity",
    "claimAccuracy",
    "issues",
    "policyId",
    "checkedAt",
  ],
  properties: {
    proof: outcome(
      ["valid", "invalid", "unknown", "not_checked"],
      "Data Integrity proof over the credential, using a remotely resolved verification method. A proof that fails cryptographic verification is reported as unknown with issue PROOF_INVALID (accepted core semantics).",
    ),
    issuerAuthorization: outcome(
      ["valid", "invalid", "unknown", "not_checked"],
      "Whether the signing key is authorized by the issuer controller document AND active in the tenant's trusted public-key history.",
    ),
    status: outcome(
      ["active", "revoked", "unknown"],
      "Revocation status from a remotely retrieved, signed, fresh, non-rolled-back status list. unknown is never active.",
    ),
    issuerTrust: outcome(
      ["trusted", "untrusted"],
      "Whether the issuer identity is on the authenticated tenant's authorized issuer list. Reachability never establishes trust.",
    ),
    presenterIdentity: outcome(
      ["not_checked"],
      "The API does not authenticate the presenter or holder.",
    ),
    claimAccuracy: outcome(
      ["not_checked"],
      "The API never asserts that contribution claims are true.",
    ),
    issues: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["code", "message"],
        properties: { code: { type: "string" }, message: { type: "string" } },
      },
    },
    policyId: {
      type: "string",
      description: "Identifier of the server-side verifier policy applied.",
    },
    checkedAt: { type: "string", format: "date-time" },
  },
} as const;

export function buildOpenApiDocument(options: {
  role: ServiceRole | null;
  includeTestRoutes: boolean;
}) {
  const issuer =
    options.role === null ||
    options.role === "issuer" ||
    options.role === "combined";
  const verifier =
    options.role === null ||
    options.role === "verifier" ||
    options.role === "combined";
  const paths: Record<string, unknown> = {
    "/health": {
      get: { responses: { "200": { description: "Process is alive" } } },
    },
    "/ready": {
      get: {
        description:
          "Role-aware readiness. Verifier-only deployments require verifier policies, trusted key histories and rollback storage; they never require issuer runtimes or idempotency storage.",
        responses: {
          "200": { description: "Ready" },
          "503": { description: "Not ready (fail closed)" },
        },
      },
    },
    "/openapi.json": {
      get: { responses: { "200": { description: "OpenAPI" } } },
    },
  };
  if (issuer) {
    paths["/v1/credentials/issue"] = {
      post: {
        security: [{ bearerAuth: [] }],
        parameters: [
          {
            name: "Idempotency-Key",
            in: "header",
            required: true,
            schema: { type: "string" },
          },
        ],
        requestBody: {
          content: { "application/json": { schema: { type: "object" } } },
        },
        responses: {
          "201": { description: "Issued" },
          "400": { description: "Bad" },
          "401": { description: "Unauthorized" },
          "403": { description: "Forbidden" },
          "409": { description: "Conflict" },
          "503": { description: "Not ready" },
        },
      },
    };
    paths["/v1/credentials/{id}"] = {
      get: {
        security: [{ bearerAuth: [] }],
        parameters: [
          {
            name: "id",
            in: "path",
            required: true,
            schema: { type: "string" },
          },
        ],
        responses: {
          "200": { description: "Credential" },
          "404": { description: "Not found" },
        },
      },
    };
    const credentialIdParameter = {
      name: "id",
      in: "path",
      required: true,
      description: "Credential identifier (urn:uuid), URL-encoded.",
      schema: {
        type: "string",
        pattern:
          "^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
      },
    };
    const idempotencyHeader = {
      name: "Idempotency-Key",
      in: "header",
      required: true,
      description:
        "1-128 characters [A-Za-z0-9_-]. Bound to tenant, principal, issuer, action, target credential and the validated request digest.",
      schema: { type: "string", pattern: "^[A-Za-z0-9_-]{1,128}$" },
    };
    const lifecycleErrors = {
      "400": errorResponse(
        "Malformed JSON, unknown field, invalid reason/contribution or missing Idempotency-Key",
      ),
      "401": errorResponse("Missing or invalid credentials"),
      "403": errorResponse(
        "Missing permission, issuer not allowed, or not authorized by the trusted authorization source",
      ),
      "404": errorResponse(
        "No credential with this identifier for the caller's tenant and issuer",
      ),
      "409": errorResponse(
        "CONFLICT (same key, different request or target), LIFECYCLE_CONFLICT (another operation on this credential), LIFECYCLE_IN_PROGRESS (another request owns this key), CREDENTIAL_NOT_ACTIVE, SOURCE_VERSION_CONFLICT or CONTRIBUTION_OVERLAP",
      ),
      "503": errorResponse(
        "Issuer or trusted authorization source unavailable; nothing was decided",
      ),
      "504": errorResponse(
        "Request deadline elapsed. The operation is NOT cancelled: retry with the same Idempotency-Key",
      ),
    };
    paths["/v1/credentials/{id}/revoke"] = {
      post: {
        summary:
          "Revoke a credential by publishing an updated signed status list",
        description:
          "Never deletes or modifies the signed credential. Uses the SDK requestRevocation and publishRevocation operations. " +
          "200 is returned only after the updated signed Bitstring Status List has been published by compare-and-swap, read back and verified. " +
          "Revoking an already revoked credential returns 200 with the same final state.",
        security: [{ bearerAuth: [] }],
        "x-required-permission": "credentials:revoke",
        parameters: [credentialIdParameter, idempotencyHeader],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                additionalProperties: false,
                required: ["reason"],
                properties: {
                  reason: {
                    type: "string",
                    enum: [
                      "issued_in_error",
                      "contribution_withdrawn",
                      "subject_request",
                      "superseded",
                    ],
                  },
                },
              },
            },
          },
        },
        responses: {
          "200": {
            description: "Revoked; the verified status list is published",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/RevocationResult" },
              },
            },
          },
          "202": {
            description:
              "Recorded and durable but not yet complete (for example the publisher is unavailable). Retry with the same Idempotency-Key; restart recovery also resumes it.",
            headers: { "Retry-After": { schema: { type: "string" } } },
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/LifecyclePending" },
              },
            },
          },
          ...lifecycleErrors,
        },
      },
    };
    paths["/v1/credentials/{id}/correct"] = {
      post: {
        summary:
          "Correct a credential: preserve the original, activate one replacement, revoke the original",
        description:
          "Uses the SDK correction lifecycle: reserve a replacement, sign it, revoke the original by publishing and verifying the updated status list, then activate the replacement. " +
          "The subject is taken from the original credential. Requires a trusted correction authorization and a trusted approval of the corrected contribution. " +
          "201 is returned only when the original is revoked and the replacement is active.",
        security: [{ bearerAuth: [] }],
        "x-required-permission": "credentials:correct",
        parameters: [credentialIdParameter, idempotencyHeader],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                additionalProperties: false,
                required: ["sourceVersion", "contribution"],
                properties: {
                  sourceVersion: {
                    type: "string",
                    minLength: 1,
                    maxLength: 256,
                  },
                  contribution: {
                    type: "object",
                    description:
                      "Corrected contribution; must satisfy the protocol schema and semantic rules.",
                  },
                },
              },
            },
          },
        },
        responses: {
          "201": {
            description:
              "Original revoked and replacement active. Location names the replacement.",
            headers: { Location: { schema: { type: "string" } } },
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/CorrectionResult" },
              },
            },
          },
          "202": {
            description:
              "Recorded and durable but publication or activation is incomplete. Retry with the same Idempotency-Key.",
            headers: { "Retry-After": { schema: { type: "string" } } },
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/LifecyclePending" },
              },
            },
          },
          ...lifecycleErrors,
        },
      },
    };
  }
  if (verifier) {
    paths["/v1/credentials/verify"] = {
      post: {
        summary:
          "Online verification under the authenticated tenant's trusted verifier policy",
        description:
          "Resolves the issuer controller document, fragment-based verification method and signed status list over the secure HTTPS resolver. " +
          "The request carries only the credential: resolver allowlists, certificate authorities, key history, trust decisions and rollback storage are server-controlled. " +
          "HTTP 200 means the verification completed; read each outcome independently. Non-2xx means the request was not processed and no verification result exists.",
        security: [{ bearerAuth: [] }],
        "x-required-permission": "credentials:verify",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                additionalProperties: false,
                required: ["credential"],
                properties: {
                  credential: {
                    type: "object",
                    description:
                      "Credential JSON object, at most 65536 bytes when serialized.",
                  },
                },
              },
            },
          },
        },
        responses: {
          "200": {
            description:
              "Verification completed. Outcomes may be invalid or unknown.",
            headers: {
              "Cache-Control": {
                schema: { type: "string", const: "no-store" },
              },
            },
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/VerificationResult" },
              },
            },
          },
          "400": errorResponse(
            "Malformed JSON or request does not match the strict schema",
          ),
          "401": errorResponse("Missing or invalid credentials"),
          "403": errorResponse("Principal lacks credentials:verify"),
          "413": errorResponse("Request or credential exceeds the size limit"),
          "415": errorResponse("Content-Type is not application/json"),
          "429": errorResponse("Rate limited"),
          "503": errorResponse(
            "No verifier policy for the tenant, verifier not ready, or concurrency limit reached",
          ),
          "504": errorResponse(
            "Verification did not complete before the request deadline",
          ),
        },
      },
    };
  }
  if (options.includeTestRoutes) {
    paths["/v1/test/secure"] = {
      get: {
        security: [{ bearerAuth: [] }],
        responses: {
          "200": { description: "Protected" },
          "401": { description: "Unauthorized" },
          "403": { description: "Forbidden" },
        },
      },
    };
    paths["/v1/test/tenants/{tenantId}/resource"] = {
      get: {
        security: [{ bearerAuth: [] }],
        responses: {
          "200": { description: "Tenant resource" },
          "403": { description: "Forbidden" },
        },
      },
    };
    paths["/v1/test/echo"] = {
      post: {
        security: [{ bearerAuth: [] }],
        responses: { "200": { description: "Echo" } },
      },
    };
  }
  return {
    openapi: "3.1.0",
    info: {
      title: "Tiwizi API (secured, private synthetic reference)",
      version: "0.1.0",
      description: "Not production ready. Synthetic engineering scope only.",
    },
    paths,
    components: {
      securitySchemes: { bearerAuth: { type: "http", scheme: "bearer" } },
      schemas: {
        Error: errorSchema,
        VerificationResult: verificationResultSchema,
        RevocationResult: {
          type: "object",
          required: [
            "credentialId",
            "state",
            "statusListCredential",
            "statusListIndex",
          ],
          properties: {
            credentialId: { type: "string" },
            state: { const: "revoked" },
            statusListCredential: { type: "string" },
            statusListIndex: { type: "string" },
            statusListDigest: {
              type: ["string", "null"],
              description:
                "SHA-256 of the verified, read-back status list document",
            },
          },
        },
        CorrectionResult: {
          type: "object",
          required: [
            "credentialId",
            "state",
            "replacesCredentialId",
            "originalState",
          ],
          properties: {
            credentialId: {
              type: "string",
              description: "Replacement credential",
            },
            state: { const: "active" },
            replacesCredentialId: { type: "string" },
            originalState: { const: "revoked" },
            statusListCredential: { type: "string" },
            statusListIndex: { type: "string" },
            originalStatusListIndex: { type: "string" },
            statusListDigest: { type: ["string", "null"] },
          },
        },
        LifecyclePending: {
          type: "object",
          required: ["status", "code", "credentialId", "phase"],
          properties: {
            status: { const: "pending" },
            code: { enum: ["REVOCATION_PENDING", "CORRECTION_PENDING"] },
            reason: {
              type: "string",
              description: "Fixed dependency or lifecycle code",
            },
            credentialId: { type: "string" },
            replacementCredentialId: { type: "string" },
            phase: {
              enum: [
                "authorized",
                "revocation_requested",
                "replacement_reserved",
              ],
            },
            requestId: { type: "string" },
          },
        },
      },
    },
  };
}
