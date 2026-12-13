// Package krt builds reactive collections from Kubernetes informers or in-memory inputs.
// A transformation can call Fetch to register dependencies on other collections.
// When those dependencies change, KRT recomputes the affected outputs.
//
// Consumers register their resource types in a kube.Registry before constructing
// a client. Build collections and indexes before calling the client's RunAndWait,
// and wait for derived collections to sync before reading their initial state.
package krt
