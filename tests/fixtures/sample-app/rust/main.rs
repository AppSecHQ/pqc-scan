// Not read by Bearer or CBOMkit: this file exists so the coverage statement has something to report.
// The name search does read it, and finds the ML-DSA signature below.
use ml_dsa::{KeyGen, MlDsa65};
use rsa::{RsaPrivateKey, RsaPublicKey};

fn main() {
    let mut rng = rand::thread_rng();
    let private_key = RsaPrivateKey::new(&mut rng, 2048).expect("key");
    let _public_key = RsaPublicKey::from(&private_key);
    let _signing_key = MlDsa65::key_gen(&mut rng);
}
