// Not read by any scanner: this file exists so the coverage statement has something to report.
use rsa::{RsaPrivateKey, RsaPublicKey};

fn main() {
    let mut rng = rand::thread_rng();
    let private_key = RsaPrivateKey::new(&mut rng, 2048).expect("key");
    let _public_key = RsaPublicKey::from(&private_key);
}
