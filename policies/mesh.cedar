// Mesh: what one agent may ask another for. visado asks these.
// visado sends the caller's JWT-SVID `sub` as agent::"<id>", the HTTP method
// as the action, and "<scheme>://<authority><path>" as http_resource::"<url>".

@id("planner-may-ask-coder-for-the-laissez-repo")
permit (
  principal == agent::"spiffe://omega.local/agents/planner",
  action == Action::"GET",
  resource == http_resource::"http://coder.omega.local/github/dyokto/laissez"
);

// Allowed here, refused one hop later: laissez's policy does not name
// example.com, so the coder's CONNECT gets a 403.
@id("planner-may-ask-coder-to-fetch-example-com")
permit (
  principal == agent::"spiffe://omega.local/agents/planner",
  action == Action::"GET",
  resource == http_resource::"http://coder.omega.local/web/example.com"
);

// Nothing permits /admin, so visado gets a deny for it.
