# One request through omega, portero, visado and laissez, then the three places
# it can be refused. Rendered by demo/render.sh (dyokto/.github demo-kit).
Require docker
Require jq

Hide
Type "source demo/setup.sh"
Enter
Wait+Screen@10m /SETUP_OK/
Type "clear"
Enter
Wait
Show

Type "# alice, bob and nobody ask the planner. portero checks them with omega."
Enter
Wait
Type "ask nobody /github/dyokto/laissez"
Enter
Wait
Sleep 1s
Type "ask bob /github/dyokto/laissez"
Enter
Wait
Sleep 2s

Type "ask alice /github/dyokto/laissez"
Enter
Wait
Sleep 5s

Hide
Type "clear"
Enter
Wait
Show

Type "# the planner asks the coder: visado checks the planner with omega"
Enter
Wait
Type "ask alice /admin"
Enter
Wait
Sleep 3s

Type "# the coder goes out: laissez checks the coder's SVID against its policy"
Enter
Wait
Type "ask alice /web/example.com"
Enter
Wait
Sleep 5s

Hide
Type "demo_cleanup"
Enter
Wait
