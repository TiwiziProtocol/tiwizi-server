// Synthetic issuer-side helpers for verification tests. These run only on the issuer side of a
// test (they hold the private signing key); the verifier under test never imports this module.
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { contexts as credentialContexts } from "@digitalbazaar/credentials-context";
import { contexts as multikeyContexts } from "@digitalbazaar/multikey-context";
import * as multikey from "@digitalbazaar/ed25519-multikey";
import * as vc from "@digitalbazaar/vc";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  BitstringStatusList,
  createCredential,
} from "@digitalbazaar/vc-bitstring-status-list";
import { createKeyHistory } from "@volunteer-protocol/sdk";

const resources = new URL("../../dist/resources/", import.meta.url);

async function pinnedContexts() {
  return new Map([
    [
      "urn:volunteer-protocol:v0.1:context",
      JSON.parse(
        await readFile(new URL("contribution.json", resources), "utf8"),
      ),
    ],
    [
      "https://www.w3.org/ns/credentials/v2",
      credentialContexts.get("https://www.w3.org/ns/credentials/v2"),
    ],
    [
      "https://www.w3.org/ns/did/v1",
      JSON.parse(await readFile(new URL("did.json", resources), "utf8")),
    ],
    [
      "https://w3id.org/security/multikey/v1",
      multikeyContexts.get("https://w3id.org/security/multikey/v1"),
    ],
  ]);
}

/** Creates a synthetic issuer with an active key and an optional published-but-untrusted key. */
export async function createSyntheticIssuer(issuer) {
  const activeKey = await multikey.generate({ controller: issuer });
  const rogueKey = await multikey.generate({ controller: issuer });
  const activePublic = await activeKey.export({
    publicKey: true,
    includeContext: true,
  });
  const roguePublic = await rogueKey.export({
    publicKey: true,
    includeContext: true,
  });
  const contexts = await pinnedContexts();
  const controllerWith = (publics) => ({
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/multikey/v1",
    ],
    id: issuer,
    assertionMethod: publics,
  });
  // The rogue key is published by the issuer controller but never trusted by the verifier history.
  const controller = controllerWith([activePublic, roguePublic]);
  const documentLoader = async (url) => {
    if (contexts.has(url))
      return {
        document: contexts.get(url),
        documentUrl: url,
        contextUrl: null,
      };
    if (url === issuer)
      return { document: controller, documentUrl: url, contextUrl: null };
    for (const key of [activePublic, roguePublic])
      if (url === key.id)
        return { document: key, documentUrl: url, contextUrl: null };
    throw new Error(`synthetic loader: ${url}`);
  };
  const suiteFor = (key) =>
    new DataIntegrityProof({ signer: key.signer(), cryptosuite });

  return {
    issuer,
    controller,
    activePublic,
    roguePublic,
    async writeTrustedHistory(path, tenantId) {
      const history = createKeyHistory({
        path,
        tenantId,
        issuer,
        authorize: () => true,
      });
      try {
        await history.register(
          "synthetic-operator",
          `register-${randomUUID()}`,
          activePublic,
        );
        history.activate(
          "synthetic-operator",
          `activate-${randomUUID()}`,
          activePublic.id,
        );
      } finally {
        history.close();
      }
    },
    async issueCredential({
      statusListCredential,
      statusListIndex = "0",
      signWith = "active",
      subjectId,
      credentialId,
    } = {}) {
      const credential = {
        "@context": [
          "https://www.w3.org/ns/credentials/v2",
          "urn:volunteer-protocol:v0.1:context",
        ],
        id: credentialId ?? `urn:uuid:${randomUUID()}`,
        type: ["VerifiableCredential", "VolunteerContributionCredential"],
        issuer,
        validFrom: new Date(Date.now() - 60_000).toISOString(),
        validUntil: new Date(Date.now() + 24 * 3_600_000).toISOString(),
        credentialSubject: {
          id: subjectId ?? `urn:uuid:${randomUUID()}`,
          contribution: {
            activityId: `urn:uuid:${randomUUID()}`,
            start: "2025-01-01T09:00:00Z",
            end: "2025-01-01T12:00:00Z",
            approvedMinutes: 180,
            role: "Synthetic volunteer",
            approvalMethod: "manual_review",
          },
        },
        credentialStatus: {
          id: `${statusListCredential}#${statusListIndex}`,
          type: "BitstringStatusListEntry",
          statusPurpose: "revocation",
          statusListIndex: String(statusListIndex),
          statusListCredential,
        },
      };
      return vc.issue({
        credential,
        suite: suiteFor(signWith === "rogue" ? rogueKey : activeKey),
        documentLoader,
      });
    },
    async signStatusList({ id, revoked = [], validFrom, validUntil }) {
      const list = new BitstringStatusList({ length: 131072 });
      for (const index of revoked) list.setStatus(index, true);
      const status = await createCredential({
        id,
        list,
        statusPurpose: "revocation",
      });
      Object.assign(status, {
        issuer,
        validFrom: validFrom ?? new Date(Date.now() - 5_000).toISOString(),
        validUntil:
          validUntil ?? new Date(Date.now() + 3_600_000).toISOString(),
      });
      return vc.issue({
        credential: status,
        suite: suiteFor(activeKey),
        documentLoader,
      });
    },
  };
}
