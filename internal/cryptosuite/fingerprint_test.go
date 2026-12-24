// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package cryptosuite

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestFingerprintKnownVector(t *testing.T) {
	// RFC 4231, test case 2.
	k := &FingerprintKey{key: []byte("Jefe")}
	if got := k.Fingerprint([]byte("what do ya want for nothing?")); got != "5bdcc146bf60" {
		t.Fatal(got)
	}
}

func TestFingerprintIgnoresDigest(t *testing.T) {
	defer SetDigest(DefaultDigest)
	k := NewFingerprintKey()
	before := k.Fingerprint([]byte("x"))
	if err := SetDigest(SHA3_512); err != nil {
		t.Fatal(err)
	}
	if got := k.Fingerprint([]byte("x")); got != before || len(got) != FingerprintLen {
		t.Fatalf("got %s, before %s", got, before)
	}
	if NewFingerprintKey().Fingerprint([]byte("x")) == before {
		t.Fatal("two new keys give the same fingerprint")
	}
}

func TestParseFingerprintKey(t *testing.T) {
	k := NewFingerprintKey()
	got, err := ParseFingerprintKey(k.Encode() + "\n")
	if err != nil || !got.Equal(k) {
		t.Fatalf("round trip: %v", err)
	}
	enc := k.Encode()
	hexKey := strings.TrimPrefix(enc, fingerprintLabel)
	for name, bad := range map[string]string{
		"empty": "", "label only": fingerprintLabel, "no label": hexKey, "short": enc[:len(enc)-2],
		"long": enc + "00", "odd": enc[:len(enc)-1], "not hex": enc[:len(enc)-1] + "z", "other label": "md5:" + hexKey,
	} {
		if _, err := ParseFingerprintKey(bad); !errors.Is(err, ErrFingerprintKey) {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(err.Error(), hexKey[:16]) {
			t.Errorf("%s: error quotes the key", name)
		}
	}
}

func TestFingerprintKeyIsNotPrinted(t *testing.T) {
	k := NewFingerprintKey()
	hexKey := strings.TrimPrefix(k.Encode(), fingerprintLabel)
	holder := struct{ K *FingerprintKey }{k}
	j, _ := json.Marshal(holder)
	out := string(j) + fmt.Sprintf("%v %+v %#v %s %x %v %+v", k, k, k, k, k, holder, holder)
	if strings.Contains(out, hexKey) || strings.Contains(out, fmt.Sprint(k.key)) || strings.Contains(out, fmt.Sprintf("%#v", k.key)) {
		t.Fatal("formatting shows the key")
	}
}
