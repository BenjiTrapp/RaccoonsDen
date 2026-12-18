package dpapi

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"math/big"
	"testing"
)

func TestUnlockWithDomainKey(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	masterKey := bytes.Repeat([]byte{0x6D}, 64)

	// Inner structure: Version(4) cbMasterKey(4) cbSuppKey(4) MasterKey.
	var msg bytes.Buffer
	binary.Write(&msg, binary.LittleEndian, uint32(2))
	binary.Write(&msg, binary.LittleEndian, uint32(len(masterKey)))
	binary.Write(&msg, binary.LittleEndian, uint32(0))
	msg.Write(masterKey)

	// PKCS#1 v1.5 type-2 pad to the modulus size, big-endian.
	k := (priv.N.BitLen() + 7) / 8
	padded := make([]byte, k)
	padded[0], padded[1] = 0x00, 0x02
	psLen := k - 3 - msg.Len()
	for i := 0; i < psLen; i++ {
		padded[2+i] = 0xFF // nonzero padding string
	}
	padded[2+psLen] = 0x00
	copy(padded[3+psLen:], msg.Bytes())

	// Encrypt with the public exponent (raw), then store little-endian.
	m := new(big.Int).SetBytes(padded)
	c := new(big.Int).Exp(m, big.NewInt(int64(priv.E)), priv.N)
	cBytes := leftPad(c.Bytes(), k)
	dkSecret := reverseBytes(cBytes)

	// DomainKey subsection: Version(4) SecretLen(4) AccessCheckLen(4) Guid(16) Secret.
	var dk bytes.Buffer
	binary.Write(&dk, binary.LittleEndian, uint32(2))
	binary.Write(&dk, binary.LittleEndian, uint32(len(dkSecret)))
	binary.Write(&dk, binary.LittleEndian, uint32(0))
	dk.Write(make([]byte, 16))
	dk.Write(dkSecret)

	// Minimal MasterKey subsection so ParseMasterKeyFile succeeds.
	var mkSub bytes.Buffer
	binary.Write(&mkSub, binary.LittleEndian, uint32(2))
	mkSub.Write(make([]byte, 16)) // salt
	binary.Write(&mkSub, binary.LittleEndian, uint32(1))
	binary.Write(&mkSub, binary.LittleEndian, calgSHA512)
	binary.Write(&mkSub, binary.LittleEndian, calgAES256)
	mkSub.Write(make([]byte, 16)) // (undecryptable dummy encrypted key)

	raw := assembleMasterKeyFile("dddddddd-dddd-dddd-dddd-dddddddddddd", mkSub.Bytes(), dk.Bytes())

	mkf, err := ParseMasterKeyFile(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !mkf.HasDomainKey() {
		t.Fatal("expected domain key subsection")
	}
	got, err := mkf.UnlockWithDomainKey(priv)
	if err != nil {
		t.Fatalf("domain unlock: %v", err)
	}
	if !bytes.Equal(got, masterKey) {
		t.Errorf("recovered masterkey mismatch")
	}
}

func TestUnlockWithDomainKeyNoSubsection(t *testing.T) {
	var mkSub bytes.Buffer
	binary.Write(&mkSub, binary.LittleEndian, uint32(2))
	mkSub.Write(make([]byte, 16))
	binary.Write(&mkSub, binary.LittleEndian, uint32(1))
	binary.Write(&mkSub, binary.LittleEndian, calgSHA512)
	binary.Write(&mkSub, binary.LittleEndian, calgAES256)
	mkSub.Write(make([]byte, 16))
	raw := assembleMasterKeyFile("11111111-1111-1111-1111-111111111111", mkSub.Bytes(), nil)

	mkf, _ := ParseMasterKeyFile(raw)
	priv, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := mkf.UnlockWithDomainKey(priv); err != ErrNoDomainKey {
		t.Errorf("want ErrNoDomainKey, got %v", err)
	}
}
