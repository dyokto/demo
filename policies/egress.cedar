// Egress: where an agent may open a tunnel. laissez asks these.
// laissez sends the agent's SPIFFE ID as Spiffe::"<id>", CONNECT as the
// action, and the CONNECT target as destination::"<host>:<port>".

@id("coder-may-reach-github")
permit (
  principal == Spiffe::"spiffe://omega.local/agents/coder",
  action == Action::"CONNECT",
  resource is destination
) when {
  resource == destination::"api.github.com:443" ||
  resource == destination::"github.com:443"
};
