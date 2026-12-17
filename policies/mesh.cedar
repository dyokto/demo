// Mesh: what one agent may ask another for, and for whom. visado asks these.
// visado sends the caller (the delegated token's client_id) as
// client::"<id>", the person it acts for (the token's sub) as
// context.principal, the HTTP method as the action, and
// "<scheme>://<authority><path>" as http_resource::"<url>".

@id("planner-may-ask-coder-for-the-laissez-repo")
permit (
  principal == client::"spiffe://omega.local/agents/planner",
  action == Action::"GET",
  resource == http_resource::"http://coder.omega.local/github/dyokto/laissez"
) when {
  context.principal.id == "spiffe://omega.local/humans/alice"
};

// Allowed here, refused one hop later: nothing in egress.cedar lets the
// coder reach example.com, so laissez gets a deny and the coder's CONNECT a
// 403.
@id("planner-may-ask-coder-to-fetch-example-com")
permit (
  principal == client::"spiffe://omega.local/agents/planner",
  action == Action::"GET",
  resource == http_resource::"http://coder.omega.local/web/example.com"
) when {
  context.principal.id == "spiffe://omega.local/humans/alice"
};

// No agent asks the coder for /admin, for anyone. A forbid rather than a
// missing permit, so omega names this policy in the decision's
// context.reasons. Nothing permits /github/dyokto/omega either, and that
// deny comes with no context at all.
@id("no-agent-may-ask-the-coder-for-admin")
forbid (
  principal,
  action,
  resource == http_resource::"http://coder.omega.local/admin"
);
