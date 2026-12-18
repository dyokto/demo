# dyokto demo

One request through five [dyokto](https://github.com/dyokto) projects: [omega](https://github.com/dyokto/omega) issues every identity and makes every decision, [portero](https://github.com/dyokto/portero) and [visado](https://github.com/dyokto/visado) enforce those decisions in front of two agents, [laissez](https://github.com/dyokto/laissez) holds the credentials at the egress, and [mustbreak](https://github.com/dyokto/mustbreak) checks that the pieces refuse what the specs say they must refuse.

## One command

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

Status: a demo, not a deployment. It runs on one machine with Docker, uses throwaway keys, and takes the shortcuts listed under [Shortcuts](#shortcuts).

## The picture

<img alt="alice calls the planner through Envoy and portero, the planner calls the coder through Envoy and visado, the coder calls GitHub through laissez. portero, visado and laissez ask omega's AuthZEN PDP, omega issues every SVID, laissez re-reads omega's bundle, and mustbreak tests omega's PDP and the edge" src="docs/flow.svg" width="760">

Three checkpoints, one source of identity and policy:

| Checkpoint | Question | Who answers | Refuses with |
| --- | --- | --- | --- |
| portero, at Envoy's edge listener | who is asking, and may they use the planner? | omega's PDP, for the person's JWT-SVID | 401 without a valid token, 403 on a deny |
| visado, at Envoy's mesh listener | may this agent, acting for this person, ask that one for this? | omega's PDP, for the delegated token omega issued the planner | 403 on a deny; on an allow it passes a Transaction Token for the person to the coder |
| laissez, at the egress | may the coder go there, and with which credential? | omega's PDP, for the coder's omega X.509-SVID; then laissez's own table picks the credential | 403 at CONNECT on a deny, 503 if omega does not answer; on an allow it mints a GitHub token for the coder |

| Project | Version | Role here |
| --- | --- | --- |
| omega | v0.17.0, built from the tag | SPIFFE issuer for alice, bob, the planner and the coder, with `--require-auth`: every PDP, issuance and audit call comes over mTLS and is bound to the caller's SPIFFE ID; SPIFFE bundle endpoint, which needs no client certificate (`--client-cert-optional`); RFC 8693 token exchange that turns alice's token into one the planner holds for her; AuthZEN 1.0 PDP with the Cedar policies in [policies/](policies/); hash-chained audit log of every decision |
| portero | v0.1.1, release binary | Envoy ext_authz at the edge: verifies the person's JWT-SVID against omega's JWKS and asks omega over mTLS |
| visado | v0.6.1, release binary | Envoy ext_authz between agents: verifies the planner's DPoP-bound delegated token against omega's JWKS, which it fetches from omega over mTLS every 10 seconds, and its RFC 8693 `act` chain, asks omega over mTLS, and passes a Transaction Token (draft-ietf-oauth-transaction-tokens-11) for alice to the coder |
| laissez | v0.3.0, release binary | The coder's egress: authenticates it by its omega X.509-SVID, asks omega over mTLS whether it may connect, and attaches a GitHub token it mints for that SVID. Re-reads omega's trust bundle, which the bundles service keeps current from omega's bundle endpoint |
| mustbreak | v0.1.3, release binary | Negative tests against omega's PDP and against the edge |

The release binaries are pinned by version and SHA-256 per architecture in [images/releases.txt](images/releases.txt). Base images are pinned by digest.

## Try it, step by step

Needs Docker with Compose v2, curl and jq, and network access for the first build (a few minutes).

### 1. Start the stack

```sh
git clone https://github.com/dyokto/demo
cd demo
make up
```

That builds omega, downloads the four releases, starts eleven containers and waits until they are up. Envoy's edge is on `127.0.0.1:8000` and omega on `127.0.0.1:8080` (HTTPS; a client certificate is required for everything but health, bundles and discovery). Inside the networks every container reaches omega at its issuer URL, `https://omega.omega.local`.

### 2. Ask as nobody, then as bob

`scripts/ask PERSON PATH` gets PERSON a JWT-SVID from omega with PERSON's certificate, sends the request to the edge and prints what each hop decided.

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
2. The planner exchanged alice's token at omega (`POST /v1/token/exchange`, over mTLS with its own X.509-SVID) for a delegated token: `sub` is alice, `act.sub` and `client_id` are the planner, and it is bound to the planner's DPoP key. It called the coder with that token and a DPoP proof. visado checked the proof, checked that the actor in `act` is the caller, and asked omega whether the planner may make this call for alice ([policies/mesh.cedar](policies/mesh.cedar)). On an allow it replaced the token with a Transaction Token for alice that the coder verifies.
3. The coder called `api.github.com` through laissez with its X.509-SVID, which it renews at omega over mTLS. It holds no GitHub credential: laissez minted an installation token for it, scoped by `config/laissez.toml` to the `laissez` repository, read-only. The fake GitHub echoes back the token it received. With a real GitHub App (see [Shortcuts](#shortcuts)) the line reads `a token from the GitHub App -> api.github.com answered for dyokto/laissez`.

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
  laissez  denied   CONNECT example.com:443: omega's PDP answered false
```

alice may use the planner, but omega does not let the planner ask the coder for `/admin`, for her or anyone: a forbid policy in [policies/mesh.cedar](policies/mesh.cedar) says so. For `example.com`, omega allows the hop, and when the coder asks laissez for a tunnel to `example.com:443`, laissez asks omega, and nothing in [policies/egress.cedar](policies/egress.cedar) lets the coder go there. laissez answers the coder with a bare 403, so `ask` takes omega's answer from omega's audit log.

### 5. Look at what was recorded

```sh
./scripts/omega '/v1/audit?limit=1000' |
  jq -r '.items[] | select(.kind == "access.evaluate") | [.decision, .payload.request.subject.id, .payload.request.resource.id] | @tsv'
./scripts/omega /v1/audit/verify | jq .
docker compose logs laissez | grep '"decision"'
```

`scripts/omega PATH` runs curl in the runner container with the runner's certificate, because omega answers no call without one.

omega keeps the three PEPs' questions in one hash-chained log: portero's are about `route::...`, visado's about `http_resource::...` with alice in `context.principal`, laissez's about `destination::<host>:<port>`. The token exchange is there too, as `token.exchange`. laissez writes its own line per request, with the coder's SPIFFE ID, the scope of the token it minted, and in `pdp_request_id` the `X-Request-ID` of its question to omega, which omega's audit row has as `request_id`.

### 6. Run every check, including mustbreak

```sh
make run
```

The runner repeats the requests above and checks each status, that the coder's Transaction Token names alice and the planner, and that omega's audit log has laissez's question about `example.com:443` with a deny. It checks that omega refuses the planner's actor token from any other workload, and that omega serves its SPIFFE bundle without a client certificate while its PDP still answers 401 without one. Then it runs mustbreak against omega's PDP (MB-20: AuthZEN requests with a required attribute missing) and against the edge (MB-03: a token for another audience; MB-18: `alg: none`). It exits non-zero if anything does not come out as expected.

```text
PASS   MB-20  MUST      Evaluation missing a required attribute; a batch where one item errors
PASS   MB-03  MUST      Access token issued by the same AS for another resource
PASS   MB-18  MUST      JWT access token with alg none, or HS256 keyed with the AS's public key
```

### 7. Rotate omega's CA

```sh
make rotate
```

```text
== 1. omega prepares the next CA
   the bundles service wrote spiffe_sequence 2; laissez re-read it:
      laissez-1  | time=... level=INFO msg="trust bundle reloaded" trust_domain=omega.local file=/material/omega-x509-bundle.pem
      laissez-1  | time=... level=INFO msg="trust bundle reloaded" trust_domain=omega.local file=/material/spiffe-bundle.json keys=2
   visado fetched omega's JWKS with the next CA's key:
      visado  ... trusted keys changed (oauth_issuers https://omega.omega.local)

== 2. omega activates it
   omega now signs with the new CA

== 3. the coder goes out with an SVID from the new CA
   the coder's new SVID is signed by "Omega Local CA", not by the CA laissez started with
   laissez accepted it: GET https://api.github.com/repos/dyokto/laissez -> 200, GitHub saw "Bearer ghs_minted_by_laissez_for_coder"
   laissez was not restarted (started at ...)

== 4. alice's request goes through visado with a token from the new CA
   alice's token is signed with kid ..., which was not in omega's JWKS at startup
   visado vouched for spiffe://omega.local/agents/planner acting for spiffe://omega.local/humans/alice; the coder answered 200
   visado was not restarted (started at ...)
```

[scripts/rotate.sh](scripts/rotate.sh) runs omega's three-step CA rotation (omega ADR 0019) up to the second step. `omega ca prepare` and a SIGHUP put the next CA in omega's bundle with a higher `spiffe_sequence`. The bundles service ([apps/bundles.go](apps/bundles.go)) fetches the bundle from omega's SPIFFE bundle endpoint every `spiffe_refresh_hint` (10 seconds here), authenticating omega's server certificate as the X.509-SVID `spiffe://omega.local/omega` against the last bundle it fetched (SPIFFE Federation §5.2.2, `https_spiffe`). It refuses a bundle whose `spiffe_sequence` is not above the one it has, and replaces `spiffe-bundle.json` and `omega-x509-bundle.pem` with a rename, which laissez re-reads at the same interval. After `omega ca activate` the coder gets an SVID from the new CA, and laissez takes it without a restart. With the bundles service stopped and the same steps run by hand, laissez refuses that SVID in the handshake (`X509-SVID chain: x509: certificate signed by unknown authority`).

visado fetches omega's JWKS (`GET /v1/jwt/bundle`) every 10 seconds over mTLS, so the next CA's key is in it after the prepare step. After the activation, alice's token from the new CA goes straight to the planner, and visado accepts the delegated token omega signs with that key, without a restart. With visado on the JWKS file the setup job wrote at startup (`jwks_file`), the same step gets 401 from visado. portero still reads omega's JWKS once (see the gaps below), so the request skips it, and `make demo` rotates last.

### 8. Stop

```sh
make down
```

`make demo` does steps 1, 6, 7 and 8 in one go, starting with the `make agent` table; CI runs it on every pull request and weekly.

## What is not connected yet

Running the projects together showed these gaps. Each is a change in one project, not in this demo.

- **omega agents cannot hand out workload SVIDs under `--require-auth`.** omega lets a caller get SVIDs only for its own SPIFFE ID, and an agent asking for a workload it attested is not that. So the planner and the coder start from certificates the pki job writes and renew them at omega themselves, instead of using the SPIFFE Workload API ([dyokto/omega#277](https://github.com/dyokto/omega/issues/277)).
- **portero reads omega's JWKS once.** The setup job writes it to a file at startup, so after an omega key rotation portero refuses new tokens until it is restarted. portero v0.1.1 can fetch a JWKS by URL, but has no setting for the CA that signed omega's server certificate ([dyokto/portero#37](https://github.com/dyokto/portero/pull/37) adds one, with a refresh in the background; the demo still pins v0.1.1).
- **omega's own TLS does not follow its CA rotation.** omega's server certificate comes from the pki job, and `--client-ca` is a file read at startup. So after `omega ca activate`, a workload that renews its SVID from the new CA cannot call omega with it until omega is restarted with a new `--client-ca`, and `omega ca retire` would leave omega serving a certificate from a CA its own bundle no longer has, which the bundles service would then refuse. `make rotate` stops after the activation.
- **portero does not use omega's AuthZEN discovery yet.** Every container reaches omega at its issuer URL, `https://omega.omega.local`, which omega's `/.well-known/authzen-configuration` names as the PDP, as AuthZEN 1.0 §9.2.3 requires. But portero v0.1.1 fetches that document without the CA in `pdp.ca_file`, so the handshake fails, and it runs with `discovery = false` until the release with [dyokto/portero#37](https://github.com/dyokto/portero/pull/37).
- **The two PEPs name things differently.** portero sends `Spiffe::"<id>"` and `route::"<template>"`, visado sends `client::"<id>"` and `http_resource::"<url>"`. One Cedar policy set has to speak both, and only `Spiffe` principals get omega's domain membership.

## Shortcuts

- A pki job writes omega's CA into omega's data directory before omega starts, and with it omega's server certificate and a client certificate for every workload and person in the demo (`apps/pki.go`). In a deployment workloads get their first SVID from an omega agent that attests them. The bundles service trusts that CA for its first fetch from omega's bundle endpoint, and after that the last bundle it fetched.
- alice and bob get their JWT-SVIDs from omega's `POST /v1/svid/jwt` with those certificates. In a deployment people sign in through omega's OIDC federation.
- The planner's actor token for the exchange is not bound to its certificate. omega checks that the actor token's `sub` is the mTLS caller, so the token is useless without the planner's key. A certificate-bound one would make omega bind the exchanged token to the certificate too, and visado accepts only DPoP-bound tokens.
- omega accepts tokens for the planner's audience as token-exchange subjects (`--token-exchange-audience`), so the planner can exchange the token alice sent it.
- GitHub is a fake unless a real GitHub App is configured. With `DEMO_GITHUB_APP_ID`, `DEMO_GITHUB_APP_INSTALLATION_ID` and `DEMO_GITHUB_APP_PRIVATE_KEY_FILE` set, `make` adds [compose.github.yaml](compose.github.yaml): laissez mints real installation tokens and the coder's request reaches api.github.com. The key is mounted into laissez only. CI does this with the repository's secrets on pushes, the weekly run and pull requests from this repository, using an App installed on `dyokto/laissez` alone with read access to contents and metadata. Without them (fork pull requests, a local run) laissez signs App JWTs with a throwaway key and the fake does not check them. `make up` prints which one is running.
- All keys are generated on the first run into the `material` volume and are readable by every container. `make down` deletes them.

## Layout

- [compose.yaml](compose.yaml): the services and the two networks (`pep` is internal: only Envoy, the PEPs and omega)
- [compose.github.yaml](compose.github.yaml): laissez with a real GitHub App instead of the fake
- [config/](config/): Envoy, portero, visado and laissez configuration
- [policies/](policies/): the Cedar policies omega loads
- [apps/](apps/): the planner, the coder, the fake GitHub, the pki job, the setup job and the bundles service (Go, standard library only)
- [scripts/ask](scripts/ask): one request, one line per checkpoint
- [scripts/omega](scripts/omega): GET a path on omega with the runner's certificate
- [scripts/agent.sh](scripts/agent.sh): the three requests behind `make agent`
- [scripts/demo.sh](scripts/demo.sh): the runner behind `make run`
- [scripts/rotate.sh](scripts/rotate.sh): the CA rotation behind `make rotate`
- [demo/](demo/): the terminal recording (`make demo-gif`, from the dyokto/.github demo kit)
- [images/](images/): the Dockerfile and the pinned release list

## License

[Apache-2.0](LICENSE).
