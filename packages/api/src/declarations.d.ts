declare module "@digitalbazaar/ed25519-multikey" {
  export interface PublicMultikey {
    "@context": "https://w3id.org/security/multikey/v1";
    id: string;
    type: "Multikey";
    controller: string;
    publicKeyMultibase: string;
    secretKeyMultibase?: string;
  }

  export interface Signer {
    id: string;
    sign(options: { data: Uint8Array }): Promise<Uint8Array>;
  }

  export interface Ed25519Multikey extends PublicMultikey {
    export(options: {
      secretKey?: boolean;
      publicKey?: boolean;
      includeContext?: boolean;
    }): Promise<PublicMultikey>;
    signer(): Signer;
  }

  export function generate(options: {
    controller: string;
  }): Promise<Ed25519Multikey>;
  export function from(key: unknown): Promise<Ed25519Multikey>;
}

declare module "@digitalbazaar/vc" {
  export function defaultDocumentLoader(url: string): Promise<{
    document: unknown;
    documentUrl: string;
    contextUrl: string | null;
  }>;
  export function issue(options: {
    credential: Record<string, unknown>;
    suite: unknown;
    documentLoader: (url: string) => Promise<{
      document: unknown;
      documentUrl: string;
      contextUrl: string | null;
    }>;
  }): Promise<unknown>;
  export function verifyCredential(options: {
    credential: Record<string, unknown>;
    suite: unknown;
    documentLoader: (url: string) => Promise<{
      document: unknown;
      documentUrl: string;
      contextUrl: string | null;
    }>;
  }): Promise<unknown>;
}

declare module "@digitalbazaar/credentials-context" {
  export const contexts: Map<string, unknown>;
}

declare module "@digitalbazaar/multikey-context" {
  export const contexts: Map<string, unknown>;
}

declare module "@digitalbazaar/data-integrity" {
  export class DataIntegrityProof {
    constructor(options: { signer?: unknown; cryptosuite: object });
  }
}

declare module "@digitalbazaar/eddsa-rdfc-2022-cryptosuite" {
  export const cryptosuite: object;
}

declare module "@digitalbazaar/vc-bitstring-status-list" {
  export class BitstringStatusList {
    constructor(options: { length: number });
  }

  export function decodeList(options: {
    encodedList: string;
  }): Promise<{ getStatus(index: number): boolean; length: number }>;

  export function createCredential(options: {
    id: string;
    list: BitstringStatusList;
    statusPurpose: "revocation";
  }): Promise<Record<string, unknown>>;
}

declare module "*.json" {
  const value: object;
  export default value;
}
