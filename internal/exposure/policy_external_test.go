package exposure_test

import (
	"reflect"
	"testing"

	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/snapshot"
)

func TestPolicyCannotBeConstructedOrMutatedAcrossPackageBoundary(t *testing.T) {
	typeOfPolicy := reflect.TypeOf(exposure.Policy{})
	for i := 0; i < typeOfPolicy.NumField(); i++ {
		if typeOfPolicy.Field(i).IsExported() {
			t.Fatalf("policy field %q is exported", typeOfPolicy.Field(i).Name)
		}
	}
	typeOfBound := reflect.TypeOf(exposure.BoundPolicy{})
	for i := 0; i < typeOfBound.NumField(); i++ {
		if typeOfBound.Field(i).IsExported() {
			t.Fatalf("bound policy field %q is exported", typeOfBound.Field(i).Name)
		}
	}
	var zero exposure.Policy
	if _, err := zero.CanonicalDigest(); err == nil || zero.HasDeclaredFlags() {
		t.Fatal("zero-value policy was accepted as validated policy evidence")
	}
	if !exposure.V1DetectorSetComplete() {
		t.Fatal("reviewed V1 detector set was not exposed as an immutable build-time fact")
	}
	var zeroBound exposure.BoundPolicy
	if zeroBound.Verify(snapshot.Snapshot{}) || len(zeroBound.PlayerSourceIDs()) != 0 {
		t.Fatal("zero-value bound policy was accepted as validated scope")
	}

	data := []byte("schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml]\nauthor_only_paths: []\ndeclared_flags: []\nflag_formats: []\n")
	policy, err := exposure.ParsePolicy(data)
	if err != nil {
		t.Fatalf("parse minimal valid external policy: %v", err)
	}
	paths := policy.PlayerPaths()
	paths[0] = "forged.txt"
	if policy.PlayerPaths()[0] != "challenge.yml" || policy.HasDeclaredFlags() {
		t.Fatal("external caller changed validated policy state or treated empty flags as release-ready")
	}
}
