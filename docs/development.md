---
title: Development and releases
---

# Development and releases

## Tests

```sh
docker build --target test .
```

That image runs `npm test`, the TypeScript build, and the manifest check. `npm test` runs `node:test` on the TypeScript sources: the GNAP client against a stub authorization server (HTTP message signatures, detached JWS, and mutual TLS, each verified by the stub's own reconstruction of the signed input), the interaction hash, bearer and audience refusals, the Shared Signals receiver against a stub transmitter, the setup script's plan, and the version numbering. Nothing is fetched from a network except `npm view` when a version command asks what is already published, and the tests set `NPM_PUBLISHED_VERSIONS` so they do not.

`npm run build` compiles `packages/gnap-caep-risc-nodejs/src` to `dist/` with TypeScript 7, strict. The tests are not part of that compilation. Node runs them by stripping the types.

Node.js 24.22.1 or later is required (`engines: >=24.22.1`), for the TypeScript sources and for the published JavaScript: it is the release that fixes HTTP2Shell (CVE-2026-111497). Node.js 24.8 is the oldest Node.js 24 whose node:crypto has every signature algorithm the library verifies (ML-DSA with a context string, SLH-DSA, Ed448, secp256k1). `require()` of the package works on it too. The library's one runtime dependency is `jose` (^6.3.1), which signs and verifies the classic JWS algorithms and ML-DSA; [Signature algorithms](algorithms.md#signature-algorithms) names the provider of each.

## Continuous integration

| Workflow | Runs on | Does |
|---|---|---|
| `tests.yml` | every push and pull request | `docker build --target test` (the suite, the build, the manifests check), the same suite on Node 24.22.1 (the engines floor), then the demo image: the sign-in page and its security headers |
| `npm-publish.yml` | pushes to `main` and `develop` that change the package | tests, stamps the version, packs, and publishes to npm with provenance |
| `pages.yml` | pushes to `main` that change the docs or the source | builds this site and the TypeDoc reference |

The demo job generates a throwaway key and does not call `/login`. That route discovers the authorization server, and the job does not run one. The home page has to render from the key files alone.

The suite image is Node 26.13.1. The `floor` job runs the same test stage on `node:24.22.1-alpine`, the oldest Node.js the engines field allows (the HTTP2Shell fix, CVE-2026-111497), so that floor stays proven.

## Branches

- **`develop`** is where work comes together: branch from it and merge back into it.
- **`main`** is what is released.

## Versions and releases

`M.N` is in the `VERSION` file; the patch number is worked out at build time from what is on npm (`scripts/version.mjs`). `main` publishes `M.N.P` under `latest`; `develop` publishes `M.N.P-next.R` under `next`. After bumping `VERSION`, run `npm run version:sync`.

The first publish needs the repository secret `NPM_TOKEN`. After the package exists, trusted publishing (this repository, workflow `npm-publish.yml`, environment `npm`) replaces it.

## Pages

GitHub Pages builds from the workflow. Before the first deployment, Pages has to exist as a workflow build:

```sh
gh api -X POST repos/rcbj/gnap-caep-risc-nodejs/pages -f build_type=workflow
```
