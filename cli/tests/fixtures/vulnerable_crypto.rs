use rsa::{Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
use x25519_dalek::{EphemeralSecret, PublicKey};
use ed25519_dalek::SigningKey;

pub fn legacy_key_exchange() {
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("failed to generate RSA key");
    let _pub_key = RsaPublicKey::from(&priv_key);
    let _scheme = Pkcs1v15Encrypt;

    let alice_secret = EphemeralSecret::random_from_rng(&mut rng);
    let _alice_pub = PublicKey::from(&alice_secret);
    let _signing = SigningKey::generate(&mut rng);
}
