// A second implementation of the public-key parts of the second vault format,
// using only the Go standard library (1.27 or newer).
//
//	go run . ../../fixtures/vault/vault-test-vectors-v2.json         # check the vectors
//	go run . -owner ../../fixtures/vault/vault-recovery-owner-vectors-v2.json
//	go run . -seal ../../fixtures/vault/vault-test-vectors-v2.json   # seal the grant's vault key
//	go run . -known-answer                 # seal the value the app opens to check its library
//	go run . -open-known-answer <hex>      # open it and print the public key hashes
//
// Message layouts are written out again here, so that a layout mistake in the
// app cannot hide in this check.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

type vectors map[string]any

func (v vectors) section(path string) vectors {
	current := v
	for _, name := range strings.Split(path, ".") {
		next, ok := current[name].(map[string]any)
		if !ok {
			fail("missing section " + path)
		}
		current = next
	}
	return current
}

func (v vectors) text(name string) string {
	value, ok := v[name].(string)
	if !ok {
		fail("missing text " + name)
	}
	return value
}

func (v vectors) number(name string) uint64 {
	value, ok := v[name].(float64)
	if !ok {
		fail("missing number " + name)
	}
	return uint64(value)
}

func (v vectors) raw(name string) []byte {
	value, err := hex.DecodeString(v.text(name))
	if err != nil {
		fail("bad hex in " + name)
	}
	return value
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "FAILED:", message)
	os.Exit(1)
}

func must[T any](value T, err error) T {
	if err != nil {
		fail(err.Error())
	}
	return value
}

var checks int

func equal(name string, got, want []byte) {
	if !bytes.Equal(got, want) {
		fail(name + " differs")
	}
	checks++
}

func lp(value []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(value))), value...)
}

func msg(domain string, fields ...[]byte) []byte {
	out := lp([]byte(domain))
	for _, field := range fields {
		out = append(out, lp(field)...)
	}
	return out
}

func u64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

func hash(value []byte) []byte {
	sum := sha256.Sum256(value)
	return sum[:]
}

var suite = []byte("svn-v2")

// hybridKey splits the seed itself and checks the result against the
// standard library's own expansion of the same seed.
func hybridKey(name string, seed, wantPublic []byte) hpke.PrivateKey {
	stream := sha3.NewSHAKE256()
	stream.Write(seed)
	expanded := make([]byte, 112)
	stream.Read(expanded)
	pq := must(mlkem.NewDecapsulationKey1024(expanded[:64]))
	curve := must(ecdh.P384().NewPrivateKey(expanded[64:]))
	key := must(hpke.NewHybridPrivateKey(pq, curve))
	equal(name+" public key", key.PublicKey().Bytes(), wantPublic)
	library := must(hpke.MLKEM1024P384().NewPrivateKey(seed))
	equal(name+" public key from the library's expansion", library.PublicKey().Bytes(), wantPublic)
	return key
}

func open(name string, key hpke.PrivateKey, sealed, info, want []byte) {
	if len(sealed) == 0 || sealed[0] != 2 {
		fail(name + " has no format byte")
	}
	plain := must(hpke.Open(key, hpke.HKDFSHA384(), hpke.AES256GCM(), info, sealed[1:]))
	equal(name, plain, want)
}

func seed(ikm []byte, salt, info string) []byte {
	return must(hkdf.Key(sha256.New, ikm, []byte(salt), info, 32))
}

func run(all vectors, sealOnly bool) error {
	identity := all.section("identity_keys")
	record := all.section("vault.upgraded_record")
	grant := all.section("grant")
	device := all.section("device")
	recovery := all.section("recovery_key")

	vaultID := []byte(record.text("vault_id"))
	scope := []byte(record.text("scope"))
	version := u64(record.number("version"))
	vaultKey := record.raw("vault_key_hex")
	context := [][]byte{vaultID, scope, version, suite}
	expand := func(domain string) []byte {
		return must(hkdf.Expand(sha256.New, vaultKey, string(msg(domain, context...)), 32))
	}
	commitment := expand("svn-tv-key-commitment-v2")
	equal("key commitment", commitment, record.raw("key_commitment_hex"))
	equal("wrap key", expand("svn-tv-wrap-key-v2"), record.raw("wrap_key_hex"))

	identityID := identity.text("identity_id")
	ikm := identity.raw("ikm_hex")
	equal("identity KEM seed", seed(ikm, identityID, "svn-vi-kem-seed-v2"), identity.raw("kem_seed_hex"))
	equal("identity ML-DSA seed", seed(ikm, identityID, "svn-vi-dsa-seed-v2"), identity.raw("dsa_seed_hex"))
	identityKey := hybridKey("identity", identity.raw("kem_seed_hex"), identity.raw("kem_public_key_hex"))

	dsa := must(mldsa.NewPrivateKey(mldsa.MLDSA87(), identity.raw("dsa_seed_hex")))
	equal("ML-DSA public key", dsa.PublicKey().Bytes(), identity.raw("dsa_public_key_hex"))
	fingerprint := identity.raw("fingerprint_hex")
	keysFingerprint := hash(msg("svn-vi-keys-fp-v2", fingerprint, suite,
		identity.raw("kem_public_key_hex"), identity.raw("dsa_public_key_hex")))
	equal("keys fingerprint", keysFingerprint, identity.raw("keys_fingerprint_hex"))
	keys := msg("svn-vi-keys-v2", []byte(identityID), u64(identity.number("user_id")), fingerprint, suite,
		identity.raw("kem_public_key_hex"), identity.raw("dsa_public_key_hex"))
	equal("keys message", keys, identity.raw("keys_message_hex"))
	if err := mldsa.Verify(dsa.PublicKey(), keys, identity.raw("dsa_signature_hex"), nil); err != nil {
		return errors.New("the stored ML-DSA signature does not verify")
	}
	checks++

	grantInfo := msg("svn-tv-grant-seal-v2", suite, vaultID, scope, version, commitment,
		[]byte(grant.text("recipient_identity_id")), keysFingerprint)
	equal("grant info", grantInfo, grant.raw("info_hex"))
	if sealOnly {
		sealed := must(hpke.Seal(identityKey.PublicKey(), hpke.HKDFSHA384(), hpke.AES256GCM(), grantInfo, vaultKey))
		fmt.Println(hex.EncodeToString(append([]byte{2}, sealed...)))
		return nil
	}
	open("grant", identityKey, grant.raw("sealed_key_hex"), grantInfo, vaultKey)

	deviceID := []byte(device.text("device_id"))
	deviceKeys := [][]byte{
		device.raw("device_sig_public_key_hex"),
		device.raw("device_enc_public_key_hex"),
		device.raw("device_kem_public_key_hex"),
	}
	deviceKey := hybridKey("device", device.raw("device_kem_seed_hex"), deviceKeys[2])
	commit := hash(msg("svn-dev-commit-v2", suite, deviceID, deviceKeys[0], deviceKeys[1], deviceKeys[2],
		device.raw("device_nonce_hex")))
	equal("device commitment", commit, device.raw("commitment_hex"))
	digest := hash(msg("svn-dev-sas-v2", suite, deviceID, fingerprint, deviceKeys[0], deviceKeys[1], deviceKeys[2],
		device.raw("device_nonce_hex"), device.raw("approver_nonce_hex")))
	digits := fmt.Sprintf("%06d", binary.BigEndian.Uint32(digest)%1_000_000)
	equal("short authentication string", []byte(digits[:3]+" "+digits[3:]), []byte(device.text("sas")))
	bundleInfo := msg("svn-dev-bundle-seal-v2", suite, deviceID, []byte(device.text("identity_id")),
		u64(device.number("user_id")), hash(deviceKeys[2]))
	equal("bundle info", bundleInfo, device.raw("bundle_info_hex"))
	open("sealed bundle", deviceKey, device.raw("sealed_bundle_hex"), bundleInfo, device.raw("bundle_hex"))

	escrowID := recovery.text("escrow_id")
	entropy := recovery.raw("recovery_key_hex")
	equal("recovery KEM seed", seed(entropy, escrowID, "svn-tv-escrow-kem-seed-v2"), recovery.raw("kem_seed_hex"))
	equal("recovery proof seed", seed(entropy, escrowID, "svn-tv-escrow-proof-seed-v2"), recovery.raw("proof_seed_hex"))
	recoveryKey := hybridKey("recovery key", recovery.raw("kem_seed_hex"), recovery.raw("kem_public_key_hex"))
	escrowInfo := msg("svn-tv-escrow-seal-v2", suite, vaultID, scope, version, commitment, []byte(escrowID),
		hash(recovery.raw("kem_public_key_hex")))
	equal("recovery key info", escrowInfo, recovery.raw("info_hex"))
	open("recovery key grant", recoveryKey, recovery.raw("sealed_key_hex"), escrowInfo, vaultKey)

	fmt.Printf("%d checks passed\n", checks)
	return nil
}

// runOwnerTags computes every case of the owner tag file.
func runOwnerTags(all vectors) {
	cases, ok := all["cases"].([]any)
	if !ok || len(cases) == 0 {
		fail("no owner tag cases")
	}
	for _, entry := range cases {
		c := vectors(entry.(map[string]any))
		name := c.text("name")
		escrowID := c.text("escrow_id")
		key := seed(c.raw("recovery_key_hex"), escrowID, "svn-tv-escrow-owner-key-v2")
		equal(name+": owner key", key, c.raw("owner_key_hex"))
		message := msg("svn-tv-escrow-owner-v2", suite, []byte(c.text("vault_id")), []byte(c.text("scope")),
			[]byte(escrowID), u64(c.number("user_id")), []byte(c.text("identity_id")),
			c.raw("fingerprint_hex"), c.raw("keys_fingerprint_hex"))
		equal(name+": owner message", message, c.raw("message_hex"))
		tag := hmac.New(sha256.New, key)
		tag.Write(message)
		equal(name+": owner tag", tag.Sum(nil), c.raw("owner_tag_hex"))
	}
	fmt.Printf("%d checks passed\n", checks)
}

// The fixed inputs of the known answer the app checks its library against. The
// seed is the private key of the MLKEM1024-P384 values in draft-ietf-hpke-pq-05.
const knownSeed = "0ba4a1ff718a4444da0016d59f449e28d8abdeac107ee105e5ac0dc1e8219b37"

var (
	knownInfo      = []byte("svn-v2 known answer")
	knownPlaintext = []byte("known")
)

func knownKey() hpke.PrivateKey {
	return must(hpke.MLKEM1024P384().NewPrivateKey(must(hex.DecodeString(knownSeed))))
}

func sealKnownAnswer() {
	sealed := must(hpke.Seal(knownKey().PublicKey(), hpke.HKDFSHA384(), hpke.AES256GCM(), knownInfo, knownPlaintext))
	fmt.Println(hex.EncodeToString(append([]byte{2}, sealed...)))
}

// openKnownAnswer prints the SHA-256 of the KEM public key and of the ML-DSA
// public key of the known seed, once the sealed value has opened.
func openKnownAnswer(value string) {
	key := knownKey()
	open("known answer", key, must(hex.DecodeString(value)), knownInfo, knownPlaintext)
	dsa := must(mldsa.NewPrivateKey(mldsa.MLDSA87(), must(hex.DecodeString(knownSeed))))
	fmt.Println(hex.EncodeToString(hash(key.PublicKey().Bytes())), hex.EncodeToString(hash(dsa.PublicKey().Bytes())))
}

func main() {
	sealOnly := flag.Bool("seal", false, "seal the grant's vault key and print it as hex")
	makeKnown := flag.Bool("known-answer", false, "seal the known answer and print it as hex")
	ownerTags := flag.Bool("owner", false, "check the owner tag file")
	openKnown := flag.String("open-known-answer", "", "open a known answer given as hex")
	flag.Parse()
	if *makeKnown {
		sealKnownAnswer()
		return
	}
	if *openKnown != "" {
		openKnownAnswer(*openKnown)
		return
	}
	if flag.NArg() != 1 {
		fail("name the vector file")
	}
	var all vectors
	if err := json.Unmarshal(must(os.ReadFile(flag.Arg(0))), &all); err != nil {
		fail(err.Error())
	}
	if *ownerTags {
		runOwnerTags(all)
		return
	}
	if err := run(all, *sealOnly); err != nil {
		fail(err.Error())
	}
}
