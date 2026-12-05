# dyokto demo

One request through five [dyokto](https://github.com/dyokto) projects: [omega](https://github.com/dyokto/omega) issues every identity and makes every decision, [portero](https://github.com/dyokto/portero) and [visado](https://github.com/dyokto/visado) enforce those decisions in front of two agents, [laissez](https://github.com/dyokto/laissez) holds the credentials at the egress, and [mustbreak](https://github.com/dyokto/mustbreak) checks that the pieces refuse what the specs say they must refuse.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="demo/demo-dark.gif">
  <img alt="Terminal: nobody gets 401 and bob gets 403 from portero; alice gets 200, with portero letting her in, visado vouching for the planner acting for alice with a Txn-Token and laissez minting a GitHub token for the coder; alice's /admin request is denied by visado and her example.com request is denied by laissez at CONNECT" src="demo/demo-light.gif" width="800">
</picture>

Status: a demo, not a deployment. It runs on one machine with Docker, uses throwaway keys, and takes the shortcuts listed under [Shortcuts](#shortcuts).

## The picture

<img alt="alice calls the planner through Envoy and portero, the planner calls the coder through Envoy and visado, the coder calls GitHub through laissez. portero and visado ask omega's AuthZEN PDP, omega issues every SVID, laissez trusts omega's bundle, and mustbreak tests omega's PDP and the edge" src="docs/flow.svg" width="760">

Three checkpoints, one source of identity and policy:

| Checkpoint | Question | Who answers | Refuses with |
| --- | --- | --- | --- |
| portero, at Envoy's edge listener | who is asking, and may they use the planner? | omega's PDP, for the person's JWT-SVID | 401 without a valid token, 403 on a deny |
| visado, at Envoy's mesh listener | may this agent, acting for this person, ask that one for this? | omega's PDP, for the delegated token omega issued the planner | 403 on a deny; on an allow it passes a Transaction Token for the person to the coder |
| laissez, at the egress | may the coder go there, and with which credential? | its own policy, for the coder's omega X.509-SVID | 403 at CONNECT; on an allow it mints a GitHub token for the coder |

| Project | Version | Role here |
| --- | --- | --- |
| omega | v0.16.0, built from the tag | SPIFFE issuer for alice, bob, the planner and the coder; RFC 8693 token exchange that turns alice's token into one the planner holds for her; AuthZEN 1.0 PDP with the Cedar policies in [policies/](policies/); hash-chained audit log of every decision |
| portero | v0.1.0, release binary | Envoy ext_authz at the edge: verifies the person's JWT-SVID against omega's JWKS and asks omega |
| visado | v0.5.0, release binary | Envoy ext_authz between agents: verifies the planner's DPoP-bound delegated token against omega's JWKS and its RFC 8693 `act` chain, asks omega, and passes a Transaction Token (draft-ietf-oauth-transaction-tokens-11) for alice to the coder |
| laissez | v0.1.0, release binary | The coder's egress: authenticates it by its omega X.509-SVID and attaches a GitHub token it mints for that SVID |
| mustbreak | v0.1.2, release binary | Negative tests against omega's PDP and against the edge |

The release binaries are pinned by version and SHA-256 per architecture in [images/releases.txt](images/releases.txt). Base images are pinned by digest.

## Try it, step by step

Needs Docker with Compose v2, curl and jq, and network access for the first build (a few minutes).

### 1. Start the stack

```sh
git clone https://github.com/dyokto/demo
cd demo
make up
```

That builds omega, downloads the four releases, starts ten containers and waits until they are up. Envoy's edge is on `127.0.0.1:8000` and omega on `127.0.0.1:8080`.

### 2. Ask as nobody, then as bob

`scripts/ask PERSON PATH` gets PERSON a JWT-SVID from omega, sends the request to the edge and prints what each hop decided.

```sh
./scripts/ask nobody /github/dyokto/laissez
./scripts/ask bob /github/dyokto/laissez
```

```text
HTTP 401
  portero  denied   token.missing
HTTP 403
  portero  denied   pdp.deny
```

portero refuses the request with no token itself. For bob it asks omega, and no policy in [policies/edge.cedar](policies/edge.cedar) permits him.

### 3. Ask as alice

```sh
./scripts/ask alice /github/dyokto/laissez
```

```text
HTTP 200
  portero  let in   spiffe://omega.local/humans/alice
  visado   vouched  spiffe://omega.local/agents/planner for spiffe://omega.local/humans/alice (Txn-Token)
  laissez  minted   Bearer ghs_minted_by_laissez_for_coder -> api.github.com/repos/dyokto/laissez
```

Each line is a different checkpoint:

1. portero verified alice's token and omega allowed her, so the planner got the request with her SPIFFE ID in `X-Portero-Subject`.
2. The planner exchanged alice's token at omega (`POST /v1/token/exchange`) for a delegated token: `sub` is alice, `act.sub` and `client_id` are the planner, and it is bound to the planner's DPoP key. It called the coder with that token and a DPoP proof. visado checked the proof, checked that the actor in `act` is the caller, and asked omega whether the planner may make this call for alice ([policies/mesh.cedar](policies/mesh.cedar)). On an allow it replaced the token with a Transaction Token for alice that the coder verifies.
3. The coder called `api.github.com` through laissez with its X.509-SVID. It holds no GitHub credential: laissez minted an installation token for it, scoped by `config/laissez.toml` to the `laissez` repository, read-only. The fake GitHub echoes back the token it received.

### 4. Ask for what one of the checkpoints refuses

```sh
./scripts/ask alice /admin
./scripts/ask alice /web/example.com
```

```text
HTTP 403
  portero  let in   spiffe://omega.local/humans/alice
  visado   denied   pdp.deny: spiffe://omega.local/agents/planner may not ask the coder for this
HTTP 403
  portero  let in   spiffe://omega.local/humans/alice
  visado   vouched  spiffe://omega.local/agents/planner for spiffe://omega.local/humans/alice (Txn-Token)
  laissez  denied   CONNECT example.com:443 is not in the coder's policy
```

alice may use the planner, but omega does not let the planner ask the coder for `/admin`, for her or anyone. For `example.com`, omega allows the hop and laissez refuses the connection, because its policy names only GitHub for the coder.

### 5. Look at what was recorded

```sh
curl -s 'http://127.0.0.1:8080/v1/audit?limit=1000' |
  jq -r '.items[] | select(.kind == "access.evaluate") | [.decision, .payload.request.subject.id, .payload.request.resource.id] | @tsv'
curl -s http://127.0.0.1:8080/v1/audit/verify | jq .
docker compose logs laissez | grep '"decision"'
```

omega keeps both PEPs' questions in one hash-chained log: portero's are about `route::...`, visado's about `http_resource::...` with alice in `context.principal`. The token exchange is there too, as `token.exchange`. laissez writes its own line per request, with the coder's SPIFFE ID and the scope of the token it minted.

### 6. Run every check, including mustbreak

```sh
make run
```

The runner repeats the requests above and checks each status and that the coder's Transaction Token names alice and the planner, then runs mustbreak against omega's PDP (MB-20: AuthZEN requests with a required attribute missing) and against the edge (MB-03: a token for another audience; MB-18: `alg: none`). It exits non-zero if anything does not come out as expected.

```text
PASS   MB-20  MUST      Evaluation missing a required attribute; a batch where one item errors
PASS   MB-03  MUST      Access token issued by the same AS for another resource
PASS   MB-18  MUST      JWT access token with alg none, or HS256 keyed with the AS's public key
```

### 7. Stop

```sh
make down
```

`make demo` does steps 1, 6 and 7 in one go; CI runs it on every pull request and weekly.

## What is not connected yet

Running the projects together showed these gaps. Each is a change in one project, not in this demo.

- **omega passes nested AuthZEN context to Cedar as JSON text.** visado sends the person as `context.principal = {type, id}`, and omega's Cedar sees a string, so [policies/mesh.cedar](policies/mesh.cedar) matches it with `like`.
- **The planner's actor token is a bearer token.** The omega agent binds the JWT-SVIDs it hands out to the workload's X.509-SVID, which omega accepts only over mTLS, and omega serves plain HTTP here (see [Shortcuts](#shortcuts)).
- **laissez does not ask omega.** Its policy is a local TOML table ([dyokto/laissez#12](https://github.com/dyokto/laissez/issues/12)). laissez's design notes plan RFC 8693 token exchange against omega for v0.2.
- **Trust bundles are files read once.** visado and laissez read omega's bundles at startup (a setup job fetches them), so an omega key rotation needs a restart ([dyokto/visado#70](https://github.com/dyokto/visado/issues/70), [dyokto/laissez#11](https://github.com/dyokto/laissez/issues/11)). portero fetches omega's JWKS by URL and refreshes it.
- **portero cannot use omega's AuthZEN discovery here.** omega's `/.well-known/authzen-configuration` names its `--issuer-url` as the PDP, which is not the address portero reaches it on, so portero runs with `discovery = false`.
- **The two PEPs name things differently.** portero sends `Spiffe::"<id>"` and `route::"<template>"`, visado sends `agent::"<id>"` and `http_resource::"<url>"`. One Cedar policy set has to speak both, and only `Spiffe` principals get omega's domain membership.

## Shortcuts

- alice and bob get their JWT-SVIDs straight from omega's `POST /v1/svid/jwt`, which is open because omega runs without `--require-auth`; that is also why omega is published on 127.0.0.1 only. In a deployment people sign in through omega's OIDC federation.
- The planner gets its actor token for the exchange from the same open endpoint. A JWT-SVID from the omega agent is bound to the planner's X.509-SVID, so omega would need it presented over mTLS. The coder gets its X.509-SVID from its omega agent over the SPIFFE Workload API.
- omega accepts tokens for the planner's audience as token-exchange subjects (`--token-exchange-audience`), so the planner can exchange the token alice sent it.
- omega, portero and visado talk plain HTTP inside the Compose network. visado says so in its startup warnings.
- GitHub is a fake. laissez signs real GitHub App JWTs with a throwaway key; the fake does not check them.
- All keys are generated on the first run into the `material` volume and are readable by every container. `make down` deletes them.

## Layout

- [compose.yaml](compose.yaml): the services and the two networks (`pep` is internal: only Envoy, the PEPs and omega)
- [config/](config/): Envoy, portero, visado and laissez configuration
- [policies/](policies/): the Cedar policies omega loads
- [apps/](apps/): the planner, the coder, the fake GitHub and the setup job (Go, standard library only)
- [scripts/ask](scripts/ask): one request, one line per checkpoint
- [scripts/demo.sh](scripts/demo.sh): the runner behind `make run`
- [demo/](demo/): the terminal recording (`make demo-gif`, from the dyokto/.github demo kit)
- [images/](images/): the Dockerfile and the pinned release list

## License

[Apache-2.0](LICENSE).
