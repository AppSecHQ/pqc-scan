// Package hybrid combines a classical key exchange with a post-quantum KEM.
package hybrid

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
)

// X25519MLKEM768 returns the two halves of a hybrid shared secret.
func X25519MLKEM768(peer *ecdh.PublicKey, ek *mlkem.EncapsulationKey768) ([]byte, []byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	classical, err := priv.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	postQuantum, _ := ek.Encapsulate()
	return classical, postQuantum, nil
}
