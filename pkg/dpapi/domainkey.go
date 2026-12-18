package dpapi

// AD domain-backup-key unlock: recover a user masterkey without the user's
// password, using the domain's DPAPI backup RSA private key.
//
// Every domain-user masterkey file carries a DomainKey subsection: the 64-byte
// masterkey RSA-encrypted to the domain controller's backup public key. The DC
// holds the matching private key (extractable via LSADump::backupkeys as a PVK).
// Given that private key as a standard *rsa.PrivateKey, this recovers the
// masterkey directly — no password, no NT hash. This is the mechanism behind
// SharpDPAPI /rpc and mimikatz dpapi::masterkey /pvk.

import (
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"math/big"
)

// ErrDomainKeyDecrypt is returned when the RSA unwrap or structure parse of the
// DomainKey subsection fails (wrong backup key, or malformed data).
var ErrDomainKeyDecrypt = errors.New("dpapi: domain-key decrypt failed")

// UnlockWithDomainKey recovers the 64-byte masterkey from the DomainKey
// subsection using the domain backup RSA private key. The DomainKey secret is
// stored little-endian; it is reversed, raw-RSA-decrypted, PKCS#1 v1.5 unpadded,
// then parsed as Version(4) cbMasterKey(4) cbSuppKey(4) MasterKey[cbMasterKey].
func (m *MasterKeyFile) UnlockWithDomainKey(priv *rsa.PrivateKey) ([]byte, error) {
	if !m.hasDomain {
		return nil, ErrNoDomainKey
	}
	// The MS backup blob is little-endian; reverse to big-endian for RSA.
	ct := reverseBytes(m.dkSecret)
	c := new(big.Int).SetBytes(ct)
	if c.Cmp(priv.N) >= 0 {
		return nil, ErrDomainKeyDecrypt
	}
	// Raw RSA: m = c^d mod n (the backup blob has no OAEP/PSS wrapping).
	pt := new(big.Int).Exp(c, priv.D, priv.N).Bytes()
	k := (priv.N.BitLen() + 7) / 8
	pt = leftPad(pt, k)
	msg, err := stripPKCS1v15(pt)
	if err != nil {
		return nil, err
	}
	if len(msg) < 12 {
		return nil, ErrDomainKeyDecrypt
	}
	cbMasterKey := binary.LittleEndian.Uint32(msg[4:8])
	if cbMasterKey < 64 || uint64(12)+uint64(cbMasterKey) > uint64(len(msg)) {
		return nil, ErrDomainKeyDecrypt
	}
	key := msg[12 : 12+cbMasterKey]
	// The trailing 64 bytes are the masterkey proper.
	m.Key = append([]byte(nil), key[len(key)-64:]...)
	return m.Key, nil
}

// reverseBytes returns a byte-reversed copy.
func reverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

// leftPad zero-pads b on the left to length n (no-op if already ≥ n).
func leftPad(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	out := make([]byte, n)
	copy(out[n-len(b):], b)
	return out
}

// stripPKCS1v15 removes RSA PKCS#1 v1.5 type-2 padding: 0x00 0x02 <nonzero PS>
// 0x00 <message>. Returns the message tail.
func stripPKCS1v15(b []byte) ([]byte, error) {
	if len(b) < 11 || b[0] != 0x00 || b[1] != 0x02 {
		return nil, ErrDomainKeyDecrypt
	}
	i := 2
	for i < len(b) && b[i] != 0x00 {
		i++
	}
	if i >= len(b) {
		return nil, ErrDomainKeyDecrypt
	}
	return b[i+1:], nil
}
