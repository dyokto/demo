<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/demo.png" alt="" width="150" align="right">

# dyokto demo

One request through five [dyokto](https://github.com/dyokto) projects: [omega](https://github.com/dyokto/omega) issues every identity and makes every decision, [portero](https://github.com/dyokto/portero) and [visado](https://github.com/dyokto/visado) enforce those decisions in front of two agents, [laissez](https://github.com/dyokto/laissez) holds the credentials at the egress, and [mustbreak](https://github.com/dyokto/mustbreak) checks that the pieces refuse what the specs say they must refuse.

## Run it

Needs Docker with Compose v2.

```sh
git clone https://github.com/dyokto/demo && cd demo
make agent
```

```text
alice -> planner -> visado -> coder; visado asks omega's AuthZEN PDP

                             THE AGENT GOT                  THE PDP ANSWERED (omega's audit log)
REQUEST                      STATUS AND CODE                DECISION  CONTEXT.REASONS
GET /github/dyokto/laissez   200, Txn-Token for alice       true      planner-may-ask-coder-for-the-laissez-repo
GET /github/dyokto/omega     403 pdp.deny                   false     -
GET /admin                   403 pdp.deny                   false     no-agent-may-ask-the-coder-for-admin
```

alice asks the planner for three things. The planner calls the coder through visado, and visado asks omega's AuthZEN PDP whether the planner may make that call for alice. On the left is what the planner got back. On the right is omega's answer to visado, taken from omega's audit log; visado does not pass it on, so the agent never sees it. `context.reasons` is omega's own field and names the policies in [policies/mesh.cedar](policies/mesh.cedar) that decided.

`make agent` starts the stack, runs [scripts/agent.sh](scripts/agent.sh), stops the stack, and fails if a row is not what it expects. CI runs it on every pull request.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="demo/demo-dark.gif">
  <img alt="Terminal: the make agent table first, with what the planner got from visado and what omega's PDP answered for three requests; then nobody gets 401 and bob gets 403 from portero; alice gets 200, with portero letting her in, visado vouching for the planner acting for alice with a Txn-Token and laissez minting a GitHub token for the coder; alice's /admin request is denied by visado and her example.com request is denied by omega's PDP at laissez's CONNECT" src="demo/demo-light.gif" width="800">
</picture>

> [!IMPORTANT]
> This is a demo, not a deployment. It runs on one machine with Docker, uses throwaway keys, and takes the shortcuts listed under [Shortcuts](#shortcuts).

## How it fits

<img alt="alice calls the planner through Envoy and portero, the planner calls the coder through Envoy and visado, the coder calls GitHub through laissez. portero, visado and laissez ask omega's AuthZEN PDP, omega issues every SVID, laissez re-reads omega's bundle, and mustbreak tests omega's PDP and the edge" src="docs/flow.svg" width="760">

| Checkpoint | Question | Who answers | Refuses with |
| --- | --- | --- | --- |
| portero, at Envoy's edge listener | who is asking, and may they use the planner? | omega's PDP, for the person's JWT-SVID | 401 without a valid token, 403 on a deny |
| visado, at Envoy's mesh listener | may this agent, acting for this person, ask that one for this? | omega's PDP, for the delegated token omega issued the planner | 403 on a deny; on an allow it passes a Transaction Token for the person to the coder |
| laissez, at the egress | may the coder go there, and with which credential? | omega's PDP, for the coder's omega X.509-SVID; then laissez's own table picks the credential | 403 at CONNECT on a deny, 503 if omega does not answer; on an allow it mints a GitHub token for the coder |

| Project | Version | Role here |
| --- | --- | --- |
| omega | v0.19.1, built from the tag | SPIFFE issuer for alice, bob, the planner and the coder, with `--require-auth`: every PDP, issuance and audit call comes over mTLS and is bound to the caller's SPIFFE ID; SPIFFE bundle endpoint, which needs no client certificate (`--client-cert-optional`); RFC 8693 token exchange that turns alice's token into one the planner holds for her; AuthZEN 1.0 PDP with the Cedar policies in [policies/](policies/); hash-chained audit log of every decision |
| portero | v1.0.0, release binary | Envoy ext_authz at the edge: verifies the person's JWT-SVID against omega's JWKS, which it fetches over mTLS every 10 seconds, and asks the PDP that omega's AuthZEN metadata names |
| visado | v0.6.2, release binary | Envoy ext_authz between agents: verifies the planner's DPoP-bound delegated token against omega's JWKS, which it fetches from omega over mTLS every 10 seconds, and its RFC 8693 `act` chain, asks omega over mTLS, and passes a Transaction Token (draft-ietf-oauth-transaction-tokens-11) for alice to the coder |
| laissez | v0.3.3, release binary | The coder's egress: authenticates it by its omega X.509-SVID, asks omega over mTLS whether it may connect, and attaches a GitHub token it mints for that SVID. Re-reads omega's trust bundle, which the bundles service keeps current from omega's bundle endpoint |
| mustbreak | v0.3.0, release binary | Negative tests against omega's PDP and against the edge |

The release binaries are pinned by version and SHA-256 per architecture in [images/releases.txt](images/releases.txt). Base images are pinned by digest.

## Step by step

[docs/walkthrough.md](docs/walkthrough.md) runs each part by hand: requests as nobody, bob and alice, the audit log, mustbreak, and a rotation of omega's CA. `make demo` runs all of it and stops the stack; CI runs it on every pull request and weekly.

## What is not connected yet

- The planner and the coder start from certificates the pki job writes and renew them at omega themselves, instead of getting them from an omega agent over the SPIFFE Workload API. omega can do this under `--require-auth` since v0.18.0 (`--agent-scope`); the demo does not run an agent yet.
- omega's server certificate does not follow its CA rotation. It comes from the pki job, so `omega ca retire` would leave omega serving a certificate from a CA its own bundle no longer has, which the bundles service would then refuse. `make rotate` stops after the activation.
- The two PEPs name things differently. portero sends `Spiffe::"<id>"` and `route::"<template>"`, visado sends `client::"<id>"` and `http_resource::"<url>"`. One Cedar policy set has to speak both, and only `Spiffe` principals get omega's domain membership.

## Shortcuts

- A pki job writes omega's CA into omega's data directory before omega starts, and with it omega's server certificate and a client certificate for every workload and person in the demo (`apps/pki.go`). In a deployment workloads get their first SVID from an omega agent that attests them. The bundles service trusts that CA for its first fetch from omega's bundle endpoint, and after that the last bundle it fetched.
- alice and bob get their JWT-SVIDs from omega's `POST /v1/svid/jwt` with those certificates. In a deployment people sign in through omega's OIDC federation.
- The planner's actor token for the exchange is not bound to its certificate. omega checks that the actor token's `sub` is the mTLS caller, so the token is useless without the planner's key. A certificate-bound one would make omega bind the exchanged token to the certificate too, and visado accepts only DPoP-bound tokens.
- omega accepts tokens for the planner's audience as token-exchange subjects (`--token-exchange-audience`), so the planner can exchange the token alice sent it.
- GitHub is a fake unless a real GitHub App is configured. With `DEMO_GITHUB_APP_ID`, `DEMO_GITHUB_APP_INSTALLATION_ID` and `DEMO_GITHUB_APP_PRIVATE_KEY_FILE` set, `make` adds [compose.github.yaml](compose.github.yaml): laissez mints real installation tokens and the coder's request reaches api.github.com. The key is mounted into laissez only. CI does this with the repository's secrets on pushes, the weekly run and pull requests from this repository, using an App installed on `dyokto/laissez` alone with read access to contents and metadata. Without them (fork pull requests, a local run) laissez signs App JWTs with a throwaway key and the fake does not check them. `make up` prints which one is running.
- All keys are generated on the first run into the `material` volume and are readable by every container. `make down` deletes them.

## License

[Apache-2.0](LICENSE).
