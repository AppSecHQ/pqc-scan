# Sample application (test fixture)

Deliberately small programs that use classical and weak cryptography in each language pqc-scan reads, plus a Rust
file and a C file that Bearer and CBOMkit cannot read. `go/hybrid` pairs X25519 with ML-KEM-768 and the Rust file
uses ML-DSA: the name search finds both, and the X25519 half of the hybrid is reported at low severity. In the
Rust and C files the name search also finds the classical algorithms (RSA, ECDH, MD5, Triple DES, Ed448), which
go into the inventory and raise no findings. The integration test scans this tree and checks what each scanner
reports. The certificate and private key under `certs/` were
generated for this fixture and protect nothing.
