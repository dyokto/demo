// Edge: what a person may ask the planner for. portero asks these.
// portero sends the person's JWT-SVID `sub` as Spiffe::"<id>", the HTTP
// method as the action, and the matched route template as route::"<template>".

@id("alice-may-use-the-planner")
permit (
  principal == Spiffe::"spiffe://omega.local/humans/alice",
  action in [Action::"GET"],
  resource is route
);
