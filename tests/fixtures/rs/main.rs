use rsa::RsaPrivateKey;
use x25519_dalek::EphemeralSecret;
fn main() {
    let k = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let s = ed25519_dalek::SigningKey::generate(&mut rng);
    let a = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng);
}
