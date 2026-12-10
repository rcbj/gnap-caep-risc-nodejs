---
title: Remote PEP
---

# Using the iya-sts Remote PEP

This library can ask iya-sts's authorization policy whether the person a GNAP grant names may do something to a resource in your application, through an embedded **Remote PEP** (Policy Enforcement Point). The PEP itself is the shared [`iya-pep`](https://github.com/rcbj/iya-pep-nodejs) package, an optional peer dependency of this library pinned to one commit (`github:rcbj/iya-pep-nodejs#47d94f54c4b6c31f3368900c28b9b0f835dccfd2`). This library builds it from your configuration, turns the GNAP sign-in into the PEP's subject, and hands it policy-change events from its Shared Signals stream. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206) and [gnap-caep-risc-nodejs #52](https://github.com/rcbj/gnap-caep-risc-nodejs/issues/52).

The PEP never permits by default. A decision is a Permit, a Deny, or Unavailable. `httpStatus()` is 200 only for a Permit and 403 for a Deny and for Unavailable. A failure of the PEP is a 403, never a Permit.

There is no feature flag. The package is loaded only when a `pep` section is present. A missing `mode` is `local`.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, per request (`POST /access/v1/evaluation`) | this process, with the PEP's own XACML engine |
| Latency | one HTTPS round trip per decision | none after the first pull |
| When iya-sts is down | every decision is Unavailable, and any cached Permit is dropped | decisions continue with the policies held |
| Policy changes | at once | on the `pep-policies-changed` event, or the next poll |
| Decision records | written by iya-sts | sent by the PEP to iya-sts's audit log |

Pick `central` when a decision must reflect a change immediately, and `local` when decisions are on a hot path or must survive a short outage. Both modes give the same answer for the same request. `local` is the default.

## Before you start

You need an iya-sts release with embedded-PEP support (iya-sts #2026, #2027 and #2028). `$API` below is `https://<host>/realm/<realm>/admin-api` (or `https://<host>/admin-api` for the default realm).

`scripts/configure-iya-sts.ts --pep` (local; a bare `--pep` is local too) or `--pep central` does the following for the demo. The GNAP client's own TLS certificate, when the realm checks mutual TLS by PKI, is issued in the same run by `issue-tls-client-certificate` (see [Credentials](../README.md#development-and-product-iya-sts)). That is the application's key, not the PEP's.

### 1. Register the application

Register the GNAP client as usual. Its identifier is the `application` the PEP is bound to.

### 2. Create the PEP's service account

The PEP signs in as a service account of its own, never as a person and never as the application:

```bash
api users/create '{"username":"pep-orders","invent":false,
  "credential":"none","serviceAccount":true,"owners":["admin-write"],
  "attributes":{"cn":"pep-orders","displayName":"pep-orders"}}'
api groups/add-member '{"group":"remote-peps","member":"pep-orders"}'
```

### 3. Make the PEP's key, certify it and bind the PEP

Only the certificate request leaves the machine. The key must not be the GNAP client instance key (`privateKey`). The library compares JWK thumbprints and refuses a match. The mutual-TLS certificate's `x5t#S256` is not that thumbprint.

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out pep-key.pem
openssl req -new -key pep-key.pem -subj /CN=pep-orders -out pep-key.csr
```

`POST /admin-api/xacml/issue-pep-credential` with `{name, csr, application}` certifies the request and binds the PEP. `POST /admin-api/xacml/set-pep-application` rebinds a key that is already certified.

### 4. Declare the claims your policy reads

The PEP sends a subject's claims only through the realm's AuthZEN catalogue. A claim with no row is not sent. The demo's row is `subject.acr` → `urn:example:acr`:

```bash
api xacml/authzen/set-attribute '{"object":"subject","property":"acr","attributeId":"urn:example:acr"}'
```

The same applies to `resource.properties`, `action.properties` and `context`.

### 5. Write the policy

The policy that decides is the application's own fine-grained policy when the application enforces one, and otherwise the realm root. The install script writes the demo application's own policy (PolicyId `urn:example:gnapdemo-orders`) and does not touch the realm root. `read` on an `order` needs an `acr`. `read` on `attribute-protected` needs the directory attribute `attr1` equal to `abc123`, which the PEP asks the PIP for. Anything else is denied.

### 6. Let the policy-change event through

If the application's entry already restricts `ssfAllowedEvents`, add `urn:iya:sts:secevent:event-type:pep-policies-changed`. An application that does not restrict the list needs nothing added.

## Credentials

The application's key, the install-time admin secret, the trust material, and the development and product differences are in the README under [Credentials](../README.md#credentials). The PEP's are these:

- **Identity.** A service account with no password, in `remote-peps`, bound to one application. Client `sts-remote-pep` at the realm's token endpoint. The access tokens are DPoP-bound (audiences `xacml:pep`, `xacml:pep-audit`, `authzen:evaluate`) and are never logged.
- **The PEP key** (`pep.assertionKey`, a path relative to the configuration file). The demo's install script writes `generated/pep-key.pem` mode 0600, never prints it, and `.dockerignore` keeps it out of the image. It is compared only with the GNAP client instance key.
- **Trust.** The PEP verifies iya-sts with `pep.tlsCa`, or with the library's `tlsCa` when that member is omitted and the value is a PEM.

## Build

The PEP is optional, as the Rust library's `pep` feature is. `iya-pep` is an optional peer dependency pinned to one commit, so installing the library does not fetch it. To enable the PEP, install the commit this library names:

```sh
npm install gnap-caep-risc-nodejs
npm install github:rcbj/iya-pep-nodejs#47d94f54c4b6c31f3368900c28b9b0f835dccfd2
```

`package.json` names the commit in `peerDependencies` (and `devDependencies`, for this repository's tests), and the lockfile resolves the same one; it is never a branch. `IYA_PEP_SPEC`, exported by the library, is that spec. The engine is not vendored in this repository. The library builds and runs without the package, and a configuration with no `pep` section never loads it. A `pep` section when the package is not installed is refused when the configuration is read: `pep is configured, and the iya-pep package is not installed; install it to enable the embedded PEP: npm install github:rcbj/iya-pep-nodejs#47d94f54c4b6c31f3368900c28b9b0f835dccfd2`. The demo depends on the package, so its image has the PEP; the test stage installs it as a development dependency and the PEP tests never skip.

## Configure

The section is off unless it is present. The PDP URL is derived from the grant endpoint, keeping the realm: `https://sts/realm/acme/gnap` and `https://sts/realm/acme/as/gnap` both give `https://sts/realm/acme`. An ID token issuer is not used.

```json
"pep": {
  "name": "pep-gnap-caep-risc-nodejs-demo",
  "mode": "local",
  "assertionKey": "generated/pep-key.pem"
}
```

| Member | Default | What it is |
|---|---|---|
| `name` | required | The PEP's service account. |
| `mode` | `local` | `local` or `central`. |
| `assertionKey` | required | The PEP's private key. A relative path is read from the configuration file's directory. |
| `pdpUrl` | the grant endpoint's realm | iya-sts, with `/realm/<id>` when the grant endpoint has one. |
| `application` | the configuration's `application` | The application the PEP is bound to. |
| `clientId` | `sts-remote-pep` | The client the assertion is presented through. |
| `signals` | on when a transmitter is configured and this section omits it | Whether the Shared Signals receiver hands over policy-change events. |
| `pollIntervalMs` | the package default | How often `local` pulls when it has no stream. |
| `permitCacheMs` | 0 (off) | `central` only. A value above 0 also asks for policy-change events. |
| `supportedObligations` | `[]` | Obligation types this application discharges. |
| `tlsCa` | the library's `tlsCa`, when that value is a PEM and this section omits it | Trust anchors for iya-sts. |

An unknown member is refused by `iya-pep`. `ssf.addSubjects` (default `true`) is not a member of the `pep` section. It is read only when a transmitter is configured.

`GnapClient.fromFile` and `GnapClient.create` start the PEP. A start that fails synchronously is a configuration error. A start that fails later makes `decide` return Unavailable.

## Decide

```ts
import { GnapClient } from 'gnap-caep-risc-nodejs';

const gnap = GnapClient.fromFile('gnap.json');
const decision = await gnap.decideGrant(grant, {
  action: 'read',
  resourceType: 'order',
  resourceId: orderId,
});
const status = decision.httpStatus(); // 200 for a Permit, 403 for anything else
if (decision.isPermit()) serve(decision.obligations);
else forbidden(status, decision.why);
```

**The decision is `iya-pep`'s `Decision`**: the value `decide` returns is the package's own, as every Rust library re-exports `iya_pep::Decision`. Its type is exported as `Decision` (`import type { Decision } from 'gnap-caep-risc-nodejs'`), declared member for member rather than re-exported from `iya-pep`, so an application without the package still type-checks; the build fails if the two ever differ. `kind` is `Permit`, `Deny` or `Unavailable`; `why`, `obligations` and `advice` are properties; `isPermit()` and `httpStatus()` are methods. `DecisionView` is the same type under this library's earlier name. When the package is not installed (and so no `pep` section is configured), the Unavailable and Deny answers have the same shape.

`decide(person, access)` is the same question for a `Person` you already hold. Neither call throws. No `pep` section is Unavailable (`no pep section is configured`).

**The subject id**, in order: the directory username (the user part of an `account` subject identifier), else the ID token's `username` claim, else `preferred_username`, else `sub`. **Properties** are the ID token claims, with `acr` and `amr` filled from the `Person` when the claims lack them. Only catalogue rows are sent.

**An ended grant** is a Deny without asking: no subject (`the grant names no subject`), a continuation this client revoked (`the grant was revoked`), or an access token whose `expiresAt` is in the past (`the grant's access token has expired`). The client remembers the last 10,000 revoked continuation URIs.

Ask whether anyone is signed in (401) before you ask the PEP.

### Obligations

A Permit can carry obligations. The PEP hands you only types listed in `supportedObligations`. Any other obligation turns the Permit into a Deny. Advice can be ignored. `central` carries advice only while the realm's `authzen.returnReasons` is on.

## Receive policy-change events

The receiver asks for `pep-policies-changed` when the PEP wants events: `local`, or `central` with `permitCacheMs` greater than 0. Give it the PEP before `start`:

```ts
receiver.setAddSubjects(gnap.config.addSubjects);
receiver.usePep(gnap.pep);
await receiver.start();
```

A stream that already exists is `PATCH`ed so the event is requested. A refusal is reported and the receiver still starts; the heartbeat then says the event is excluded. The event is a hint: the PEP pulls with its own credential.

Add Subject and Remove Subject are on by default (`ssf.addSubjects`). Each subject is added once, verified `true`, and removed when the last local sign-in for it ends. A refusal is reported once and does not fail the sign-in. When the PEP wants events, the receiver also adds the application as `{format: 'opaque', id: <application>}` and never removes it.

The receiver reports stream state to the PEP: `requested` or `excluded` after the stream starts and after each good poll, and `down` after a failed poll or `stop`. A later good poll restores the state saved at start.

## Operate

`gnap.pepStatus()` is what `GET /live-status` puts under `pep`: `registered`, `holdsPolicy`, `mode`, `policyCount`, `eventsReceived`, `syncToken`, `lastError`, and the stream state. It holds no credential. In the console the PEP is under **Protocols → XACML → Remote PEPs**.

Rotate the key by deleting the file and running the install script with `--pep`, or by certifying a new key with `issue-pep-credential` and replacing the file.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| Every decision Unavailable, `registered` false, a 403 | The PEP is not bound to this application. Repeat the certify step with the right `application`. |
| Unavailable naming the token endpoint | The key is not certified, or the account is not in `remote-peps`. |
| Unavailable, "no policy is held yet" (`local`) | The first pull has not succeeded. Read `lastError`. |
| Deny for a property you sent | That resource, action, or context member has no catalogue row. Subject claims without a row are dropped, not refused. |
| Deny although the policy should permit | The policy reads a claim with no catalogue row, or a Permit carried an obligation type missing from `supportedObligations`. |
| Policy changes take minutes (`local`) | The stream is not carrying `pep-policies-changed` (`ssfAllowedEvents`, or the transmitter refused the `PATCH`). |
| The configuration is refused for the assertion key | It is the GNAP client instance key. The PEP needs a key of its own. |
| `pep is configured, and the iya-pep package is not installed` | Install the commit the message names. |

## Test central and local agree

`packages/gnap-caep-risc-nodejs/test/authzen_cases.json` is the AuthZEN table (58 cases). `npm test` does not contact iya-sts. `python3 scripts/live_iya_sts.py --authzen` provisions the table (people, catalogue rows, policies, and a central and a local PEP per group, each with its own key) and runs `scripts/authzen-live.ts` in the tools image. That run sets `authzen.returnReasons`. It fails unless central, local, and the table agree, and prints `cases`, `centralEqualsLocal`, `bothEqualExpected`, and each mismatch. `--write-xacml` writes the XACML iya-sts stored back into the table. `GNAP_AUTHZEN_LIVE` unset makes `authzen-live.ts` exit without calling iya-sts.

## The demo and testing protected pages

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Request verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.

With a `pep` section, the demo decides two pages after a sign-in. Signed out, both are 401 and the page says "Sign in first". Then `httpStatus()` is the response: 200 on a Permit, 403 on a Deny and on Unavailable ("The PEP could not decide").

- `GET /attribute-protected` is `read` on resource type `attribute-protected`, id `attr1`. A Permit says your `attr1` is `abc123`.
- `GET /orders/<id>` is `read` on an `order`. Any other method is `write`. `GET /orders/42` is the page the nav links.
- The signed-in top bar links Demo home, Attribute-protected, and Order 42. The account menu names the username (not `sub`) and posts Sign out to `/logout`.
- `GET /live-status` includes `pep` when a client is loaded. `GET /pep-status` is the same fact for a signed-in browser: `registered`, `mode`, and `policy.held`.

```sh
ADMIN_API_CLIENT_SECRET=… node scripts/configure-iya-sts.ts --config demo/gnap.json --pep local
```

The test user is given `attr1=abc123`. Defining that custom attribute uses one `admin:security` token. A Security Administrator refusal is not fatal: the script says what to add under Directory → Policies → Attribute policy → Custom attributes, then tries the value anyway.

- **Unit.** `npm test` covers the PDP URL, the subject, ended grants, `ssf.addSubjects`, the same-key refusal, and the receiver's opaque subject and stream state. `iya-pep` is a development dependency and the PEP tests fail rather than skip without it. A child process that hides the package checks that the library still loads and answers, and that a `pep` section is refused with the message above. The manifest, the exported spec and the lockfile name the same commit. No test binds port 3000, 8081, or 18481–18495, and none starts iya-sts.
- **Live** (`python3 scripts/live_iya_sts.py --pep`). Central, then local: `GET /orders/42` is 200, `POST` is 403, `GET /attribute-protected` is 200 for `gnap-caep-risc-nodejs-demo-user` and 403 for `gnap-caep-risc-nodejs-demo-denied` (`attr1=not-abc123`). The denied user's `GET /orders/42` is still 200. iya-sts's stored XACML must equal `packages/gnap-caep-risc-nodejs/test/demo_orders_policy.xml`. After the application's own policy is changed to deny `read`, local mode must apply it by `pep-policies-changed` within `PEP_FLIP_TIMEOUT` (default 30 s).
- **Browser** (`python3 scripts/live_iya_sts.py --ui`). A fresh iya-sts, `--pep local`, then headless Chromium in the Dockerfile's `ui-browser` stage. The allowed user gets 200 on both pages. The denied user, in a new browser context, gets 403 on `/attribute-protected` and 200 on `GET /orders/42`. `POST /orders/42` is 403 for both. Screenshots go to `LIVE_UI_OUT`.

## See also

- [iya-pep](https://github.com/rcbj/iya-pep-nodejs): the package's own API.
- iya-sts's [Remote PEP](https://rcbj.github.io/iya-sts/remote-pep.html) page: the service's side of the binding.
- The README's [Credentials](../README.md#credentials).
