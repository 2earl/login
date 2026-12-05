// The parts of node:crypto that src/saml.ts and src/passwords.ts use. Workers provide them with
// nodejs_compat; declaring them here keeps Node's whole type library out of the Worker's types.
declare module 'node:crypto' {
  export class X509Certificate {
    constructor(buffer: string);
    /** The end of the validity period, as a date string. */
    readonly validTo: string;
  }

  /** scrypt key derivation (RFC 7914). The key arrives as a Buffer (a Uint8Array). */
  export function scrypt(
    password: string | Uint8Array,
    salt: string | Uint8Array,
    keylen: number,
    options: { N: number; r: number; p: number; maxmem?: number },
    callback: (error: Error | null, derivedKey: Uint8Array) => void,
  ): void;
}
