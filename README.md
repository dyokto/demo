# dyokto demo

One request through five dyokto projects. omega issues every identity and makes every decision, portero and visado enforce them in front of two agents, laissez holds the credentials at the egress, and mustbreak checks that the pieces refuse what the specs say they must refuse.

Status: a demo, not a deployment. It runs on one machine with Docker, uses throwaway keys, and takes the shortcuts listed under [Shortcuts](#shortcuts).

## The picture

```text
 alice (JWT-SVID from omega)
   |
   v
 Envoy :8000 (edge) --ext_authz--> portero --AuthZEN--> omega  "may alice use the planner?"
   |
   v
 planner (JWT-SVID from its omega agent)
   |
   v
 Envoy :80 (mesh) --ext_authz--> visado --AuthZEN--> omega     "may the planner ask the coder?"
   |                                                           visado mints a Txn-Token
   v
 coder (verifies the Txn-Token; X.509-SVID from its omega agent)
   |
   v
 laissez (mTLS with the coder's SVID; policy: api.github.com, repo laissez, read)
   |                                                           mints a GitHub installation token
   v
 GitHub (a fake that echoes the Authorization header it received)

 mustbreak --> omega's PDP (AuthZEN 1.0 MB-20) and the edge (MB-03, MB-18)
```

| Project | Version | Role here |
| --- | --- | --- |
| [omega](https://github.com/dyokto/omega) | v0.15.2 (built from the tag) | SPIFFE issuer for alice, bob, the planner and the coder; AuthZEN 1.0 PDP with the Cedar policies in [policies/](policies/); hash-chained audit log of every decision |
| [portero](https://github.com/dyokto/portero) | v0.1.0 (release binary) | Envoy ext_authz at the edge: verifies the person's JWT-SVID against omega's JWKS and asks omega |
| [visado](https://github.com/dyokto/visado) | v0.5.0 (release binary) | Envoy ext_authz between agents: verifies the planner's JWT-SVID against omega's SPIFFE bundle, asks omega, and passes a Transaction Token (draft-ietf-oauth-transaction-tokens-11) to the coder |
| [laissez](https://github.com/dyokto/laissez) | v0.1.0 (release binary) | The coder's egress: authenticates it by its omega X.509-SVID and attaches a GitHub token it mints for that SVID |
| [mustbreak](https://github.com/dyokto/mustbreak) | v0.1.2 (release binary) | Negative tests against omega's PDP and against the edge |

The release binaries are pinned by version and SHA-256 per architecture in [images/releases.txt](images/releases.txt). Base images are pinned by digest.

## Run it

Needs Docker with Compose v2 and network access for the first build.

```sh
make demo      # docker compose up -d --build --wait, then docker compose run --rm runner
make down      # docker compose down -v
```

The runner exits non-zero if any check does not come out as expected. This is its output on 2026-12-05 (arm64, Docker 29.9.2):

```text
== 1. portero at the edge: who is asking?
   ok   no token -> 401
      {"error":"token.missing"}
   ok   bob (omega's PDP has no policy for him) -> 403
      {"error":"pdp.deny"}

== 2. the whole path: alice -> portero -> planner -> visado -> coder -> laissez -> GitHub
   ok   alice asks the planner about dyokto/laissez -> 200
      {
        "portero let in": "spiffe://omega.local/humans/alice",
        "planner calls as": "spiffe://omega.local/agents/planner",
        "visado vouched for (Txn-Token)": {
          "agent": "spiffe://omega.local/agents/planner",
          "sub": "spiffe://omega.local/agents/planner",
          "scope": "tools.read",
          "txn": "7cd15ec6-a429-4b36-900f-ddf966afdfa7"
        },
        "credential GitHub saw": "Bearer ghs_minted_by_laissez_for_coder"
      }

== 3. visado between agents: may the planner ask for this?
   ok   alice asks for /admin: portero allows alice, omega denies the planner at visado -> 403
   ok   alice asks about dyokto/omega: no policy lets the planner ask the coder for it -> 403

== 4. laissez at the egress: may the coder go there?
   ok   alice asks for example.com: visado allows it, laissez refuses the CONNECT -> 403

== 5. omega's audit log: both PEPs' questions, one hash chain
      portero  allow  Spiffe::spiffe://omega.local/humans/alice  GET  route::/admin
      visado   deny   agent::spiffe://omega.local/agents/planner  GET  http_resource::http://coder.omega.local/admin
      ...
   chain verified: 20 entries, head 54906c9a0b2f6119

== 6. mustbreak: send what the specs forbid
PASS   MB-20  MUST      Evaluation missing a required attribute; a batch where one item errors
PASS   MB-03  MUST      Access token issued by the same AS for another resource
PASS   MB-18  MUST      JWT access token with alg none, or HS256 keyed with the AS's public key
```

laissez writes its own audit line for each request (`docker compose logs laissez`): the coder's SPIFFE ID, `identity_method: x509-svid`, the destination, and the scope of the token it minted.

## What is not connected yet

Running the projects together showed these gaps. Each is a change in one project, not in this demo.

- **The person's identity stops at the planner.** visado sees the planner, not alice. Carrying alice through needs an RFC 8693 token with `act`, and omega's `POST /v1/token/exchange` issues one, but visado accepts an `act` token only from a caller that proves key possession (DPoP with `cnf.jkt`, or WIT + WPT), and treats it as an OAuth access token, which needs `client_id` or `azp`. omega's exchanged tokens carry neither.
- **laissez does not ask omega.** Its policy is a local TOML table. laissez's design notes plan RFC 8693 token exchange against omega for v0.2; asking omega's PDP at CONNECT is not planned yet.
- **Trust bundles are files read once.** visado and laissez read omega's bundles at startup (a setup job fetches them), so an omega key rotation needs a restart. portero fetches omega's JWKS by URL and refreshes it.
- **portero cannot use omega's AuthZEN discovery here.** omega's `/.well-known/authzen-configuration` names its `--issuer-url` as the PDP, which is not the address portero reaches it on, so portero runs with `discovery = false`.
- **The two PEPs name things differently.** portero sends `Spiffe::"<id>"` and `route::"<template>"`, visado sends `agent::"<id>"` and `http_resource::"<url>"`. One Cedar policy set has to speak both, and only `Spiffe` principals get omega's domain membership.

## Shortcuts

- alice and bob get their JWT-SVIDs straight from omega's `POST /v1/svid/jwt`, which is open because omega runs without `--require-auth`. In a deployment people sign in through omega's OIDC federation. The planner and coder do get theirs from an omega agent over the SPIFFE Workload API, one agent and socket volume each.
- omega, portero and visado talk plain HTTP inside the Compose network. visado says so in its startup warnings.
- GitHub is a fake. laissez signs real GitHub App JWTs with a throwaway key; the fake does not check them.
- All keys are generated on the first run into the `material` volume and are readable by every container. `make down` deletes them.

## Layout

- [compose.yaml](compose.yaml): the services and the two networks (`pep` is internal: only Envoy, the PEPs and omega)
- [config/](config/): Envoy, portero, visado and laissez configuration
- [policies/](policies/): the Cedar policies omega loads
- [apps/](apps/): the planner, the coder, the fake GitHub and the setup job (Go, standard library only)
- [scripts/demo.sh](scripts/demo.sh): the runner
- [images/](images/): the Dockerfile and the pinned release list

## License

[Apache-2.0](LICENSE).
