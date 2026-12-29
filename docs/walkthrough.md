# Walkthrough

The parts of the [demo](../README.md), one at a time. Needs Docker with Compose v2, curl and jq, and network access for the first build (a few minutes).

## 1. Start the stack

```sh
git clone https://github.com/dyokto/demo
cd demo
make up
```

That builds omega, downloads the four releases, starts eleven containers and waits until they are up. Envoy's edge is on `127.0.0.1:8000` and omega on `127.0.0.1:8080` (HTTPS; a client certificate is required for everything but health, bundles and discovery). Inside the networks every container reaches omega at its issuer URL, `https://omega.omega.local`.

## 2. Ask as nobody, then as bob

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

portero refuses the request with no token itself. For bob it asks omega, and no policy in [policies/edge.cedar](../policies/edge.cedar) permits him.

## 3. Ask as alice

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
2. The planner exchanged alice's token at omega (`POST /v1/token/exchange`, over mTLS with its own X.509-SVID) for a delegated token: `sub` is alice, `act.sub` and `client_id` are the planner, and it is bound to the planner's DPoP key. It called the coder with that token and a DPoP proof. visado checked the proof, checked that the actor in `act` is the caller, and asked omega whether the planner may make this call for alice ([policies/mesh.cedar](../policies/mesh.cedar)). On an allow it replaced the token with a Transaction Token for alice that the coder verifies.
3. The coder called `api.github.com` through laissez with its X.509-SVID, which it renews at omega over mTLS. It holds no GitHub credential: laissez minted an installation token for it, scoped by `config/laissez.toml` to the `laissez` repository, read-only. The fake GitHub echoes back the token it received. With a real GitHub App (see [Shortcuts](../README.md#shortcuts)) the line reads `a token from the GitHub App -> api.github.com answered for dyokto/laissez`.

## 4. Ask for what one of the checkpoints refuses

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

alice may use the planner, but omega does not let the planner ask the coder for `/admin`, for her or anyone: a forbid policy in [policies/mesh.cedar](../policies/mesh.cedar) says so. For `example.com`, omega allows the hop, and when the coder asks laissez for a tunnel to `example.com:443`, laissez asks omega, and nothing in [policies/egress.cedar](../policies/egress.cedar) lets the coder go there. laissez answers the coder with a bare 403, so `ask` takes omega's answer from omega's audit log.

## 5. Look at what was recorded

```sh
./scripts/omega '/v1/audit?limit=1000' |
  jq -r '.items[] | select(.kind == "access.evaluate") | [.decision, .payload.request.subject.id, .payload.request.resource.id] | @tsv'
./scripts/omega /v1/audit/verify | jq .
docker compose logs laissez | grep '"decision"'
```

`scripts/omega PATH` runs curl in the runner container with the runner's certificate, because omega answers no call without one.

omega keeps the three PEPs' questions in one hash-chained log: portero's are about `route::...`, visado's about `http_resource::...` with alice in `context.principal`, laissez's about `destination::<host>:<port>`. The token exchange is there too, as `token.exchange`. laissez writes its own line per request, with the coder's SPIFFE ID, the scope of the token it minted, and in `pdp_request_id` the `X-Request-ID` of its question to omega, which omega's audit row has as `request_id`.

## 6. Run every check, including mustbreak

```sh
make run
```

The runner repeats the requests above and checks each status, that the coder's Transaction Token names alice and the planner, and that omega's audit log has laissez's question about `example.com:443` with a deny. It checks that omega refuses the planner's actor token from any other workload, and that omega serves its SPIFFE bundle without a client certificate while its PDP still answers 401 without one. Then it runs mustbreak against omega's PDP (MB-20: AuthZEN requests with a required attribute missing) and against the edge (MB-03: a token for another audience; MB-18: `alg: none`). It exits non-zero if anything does not come out as expected.

```text
PASS   MB-20  MUST      Evaluation missing a required attribute; a batch where one item errors
PASS   MB-03  MUST      Access token issued by the same AS for another resource
PASS   MB-18  MUST      JWT access token with alg none, or HS256 keyed with the AS's public key
```

## 7. Rotate omega's CA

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

[scripts/rotate.sh](../scripts/rotate.sh) runs omega's three-step CA rotation (omega ADR 0019) up to the second step. `omega ca prepare` and a SIGHUP put the next CA in omega's bundle with a higher `spiffe_sequence`. The bundles service ([apps/bundles.go](../apps/bundles.go)) fetches the bundle from omega's SPIFFE bundle endpoint every `spiffe_refresh_hint` (10 seconds here), authenticating omega's server certificate as the X.509-SVID `spiffe://omega.local/omega` against the last bundle it fetched (SPIFFE Federation §5.2.2, `https_spiffe`). It refuses a bundle whose `spiffe_sequence` is not above the one it has, and replaces `spiffe-bundle.json` and `omega-x509-bundle.pem` with a rename, which laissez re-reads at the same interval. After `omega ca activate` the coder gets an SVID from the new CA, and laissez takes it without a restart. With the bundles service stopped and the same steps run by hand, laissez refuses that SVID in the handshake (`X509-SVID chain: x509: certificate signed by unknown authority`).

visado fetches omega's JWKS (`GET /v1/jwt/bundle`) every 10 seconds over mTLS, so the next CA's key is in it after the prepare step. After the activation, alice's token from the new CA goes straight to the planner, and visado accepts the delegated token omega signs with that key, without a restart. With visado on the JWKS file the setup job wrote at startup (`jwks_file`), the same step gets 401 from visado. portero still reads omega's JWKS once (see [the gaps](../README.md#what-is-not-connected-yet)), so the request skips it, and `make demo` rotates last.

## 8. Stop

```sh
make down
```

`make demo` does steps 1, 6, 7 and 8 in one go, starting with the `make agent` table; CI runs it on every pull request and weekly.
