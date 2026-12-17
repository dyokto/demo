// Command demoapp holds the small pieces of the dyokto demo that are not
// dyokto projects themselves: the two agents (planner, coder), a fake GitHub,
// the one-shot setup that writes keys and trust bundles for the rest, and the
// service that keeps omega's trust bundle current.
//
// None of it is meant to be deployed. It exists so that omega, portero,
// visado and laissez have real callers and a real upstream to sit between.
package main

import (
	"fmt"
	"log"
	"os"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: demoapp pki|setup|bundles|token|planner|coder|fakegithub|rotation-check")
		os.Exit(1)
	}
	var err error
	switch os.Args[1] {
	case "pki":
		err = runPKI()
	case "setup":
		err = runSetup()
	case "bundles":
		err = runBundles()
	case "rotation-check":
		err = runRotationCheck()
	case "token":
		err = runToken(os.Args[2:])
	case "planner":
		err = runPlanner()
	case "coder":
		err = runCoder()
	case "fakegithub":
		err = runFakeGitHub()
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Fatalf("%s: %v", os.Args[1], err)
	}
}

// env returns the value of the environment variable key, or def when unset.
func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
