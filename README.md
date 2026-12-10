# @idun-org/eudi-verifier

Framework-independent TypeScript foundation for EUDI presentation verification, developed under Idun. Source: [@idun-org/eudi-verifier](https://github.com/idun-org/eudi-verifier). This repository is separate from the Idun website. Danish wallet behavior lives in [@idun-org/altid](https://github.com/idun-org/altid).

## Current milestone

Implemented: a deliberately restricted DCQL query builder (one mdoc, explicit required claims), short-lived presentation sessions, 256-bit random identifiers, per-session P-256 encryption keys, `direct_post.jwt` envelope decryption with JOSE, state/query/document-type checks, required-claim matching, and an atomic replay-guard contract. Responses return only requested claims.

**This is not yet a complete credential verifier or a production login system.** The caller must supply an `MdocVerificationBackend`. There is no default backend and no fallback that accepts decoded data. The tests use a clearly marked stand-in for that backend and do not establish credential-level cryptographic correctness or wallet interoperability.

Supported now: `mso_mdoc`, OpenID4VP 1.0-style DCQL `vp_token` objects, encrypted responses using ECDH-ES with A128GCM/A256GCM. Multiple credentials, alternatives, bare legacy VP tokens, unsigned/plain responses, SD-JWT VC, issuance and proximity/Signed QR are outside this first milestone. This package does not claim general EUDI conformance or certification.

## Development

Use Bun. The implementation uses Web Crypto and JOSE, targets ES2022, and builds ESM JavaScript plus TypeScript declarations.

```sh
bun install
bun run check
bun test
bun run build
```

The GitHub repository is public. The package retains `private: true` and remains unpublished while the API, release process, and license are being settled. No registry release is configured.

## Server integration

The GitHub repository uses `@idun-org`; the local package name and imports currently use `@idun/eudi-verifier`.

```ts
import { createMdocQuery, createPresentationSession, verifyEncryptedPresentation } from '@idun/eudi-verifier'

const query = createMdocQuery({
  id: 'identity',
  docType: 'example.identity.1',
  claims: [{ path: ['example.identity.1', 'age_over_18'], intent_to_retain: false, values: [true] }]
})

const session = await createPresentationSession({
  clientId: configuredClientId,
  responseUri: 'https://verifier.example/response',
  query
})

// Persist server-side state and send a profile-specific request to the wallet.
// On its callback, load that trusted session and provide your backend and replay guard.
const presentation = await verifyEncryptedPresentation({
  session,
  response: encryptedWalletResponse,
  backend: configuredMdocBackend,
  replayGuard: durableReplayGuard
})
```

All configuration and session objects are trusted server inputs. Do not construct them from callback fields. Treat an unverified JWE `kid` only as a bounded lookup hint: the selected private key, authenticated header, stored state and credential proof must all match before accepting a result. Bound HTTP request sizes before parsing form bodies as well as respecting this library's encrypted-token size limit.

### Credential backend contract

The backend must validate the original encoded mdoc, not a reconstruction that loses signed CBOR bytes. Before returning, it must verify:

- Exactly one document, successful DeviceResponse status, matching document/MSO types, and every disclosed item's MSO digest.
- Issuer signature and an RFC 5280 certificate path or explicitly pinned issuer certificate, anchored in separately configured trust. Never accept certificates merely because a wallet included them.
- Certificate and MSO validity, using the supplied clock, and the credential's signed status-list reference when present. Status fetching must have controlled destinations, timeouts, response/decompression limits, signature/trust validation and freshness checks. Unknown or unavailable required status must fail closed.
- Device signature/holder binding with the OpenID4VP 1.0 final session transcript derived from the exact stored client id, nonce, response URI and decoded SHA-256 encryption-key JWK thumbprint. Reject draft-era transcript substitution.
- Signature algorithms and other profile constraints from the backend's trusted configuration. The AltID backend must enforce the Danish profile's ES256 issuer/device algorithms and status rules.

The next milestone is selecting and implementing this backend against independent mdoc test vectors and real wallet presentations. The injection boundary keeps issuer trust, certificate handling and credential cryptography replaceable without moving country policy into this package.

### State and replay handling

`ReplayGuard.consume()` must be atomic across workers. Reserve the id until the supplied expiry, reject reuse, and fail closed on storage errors. Invalid responses also consume their session, so retries start a new session. Keep session, nonce and key lifetimes aligned. TTL defaults to 180 seconds and may be configured from 1 to 300 seconds.

The generated private CryptoKey is non-extractable. This initial session object is process-local: an HTTP adapter must retain it securely and route callbacks to the owning process. Durable encrypted key storage or a separate key-management implementation is still needed for a restart-safe, multi-worker service. Never serialize secrets to a browser or log raw presentations, private keys or personal claims. Application cookie binding, account mapping, authorization and session issuance belong outside this generic package.

## Reference

[OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html). The implementation's limited scope above is intentional and is not a claim to implement the entire specification.
