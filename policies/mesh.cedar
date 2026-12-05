// Mesh: what one agent may ask another for, and for whom. visado asks these.
// visado sends the caller (the delegated token's client_id) as
// client::"<id>", the person it acts for (the token's sub) as
// context.principal, the HTTP method as the action, and
// "<scheme>://<authority><path>" as http_resource::"<url>". omega hands a
// nested context object to Cedar as its JSON text, hence the `like`.

@id("planner-may-ask-coder-for-the-laissez-repo")
permit (
  principal == client::"spiffe://omega.local/agents/planner",
  action == Action::"GET",
  resource == http_resource::"http://coder.omega.local/github/dyokto/laissez"
) when {
  context.principal like "*\"id\":\"spiffe://omega.local/humans/alice\"*"
};

// Allowed here, refused one hop later: laissez's policy does not name
// example.com, so the coder's CONNECT gets a 403.
@id("planner-may-ask-coder-to-fetch-example-com")
permit (
  principal == client::"spiffe://omega.local/agents/planner",
  action == Action::"GET",
  resource == http_resource::"http://coder.omega.local/web/example.com"
) when {
  context.principal like "*\"id\":\"spiffe://omega.local/humans/alice\"*"
};

// Nothing permits /admin, so visado gets a deny for it.
