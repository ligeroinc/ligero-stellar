package main

import "testing"

func TestFixedNativePrecomputationPreservesBinding(t *testing.T) {
	r, p := recursiveTestFixture(t)
	prepared, err := prepareRecursiveNative(r)
	if err != nil {
		t.Fatal(err)
	}
	_, want, _, err := BuildRecursiveWitness(r, p)
	if err != nil {
		t.Fatal(err)
	}
	r.ID = "modified"
	r.Layout[0] = 99
	if _, _, _, err = BuildRecursiveWitness(r, p); err == nil {
		t.Fatal("untrusted modified relation accepted")
	}
	_, got, _, err := prepared.Build(p)
	if err != nil || !recursiveTupleEqual(want, got) {
		t.Fatalf("prepared context did not preserve trusted snapshot: %v", err)
	}
	p.RelationID = "modified"
	if _, _, _, err = prepared.Build(p); err == nil {
		t.Fatal("prepared context accepted proof with substituted relation")
	}
	omega := columnRoot(32, false)
	a, b := newColumnFFTPlan(32, omega, true), newColumnFFTPlan(32, omega, true)
	if a != b {
		t.Fatal("fixed FFT plan was rebuilt")
	}
	if a == newColumnFFTPlan(32, omega, false) {
		t.Fatal("forward and inverse plans aliased")
	}
}
