//! Signing in with a passkey: the browser's WebAuthn, and the checks the
//! standard asks of a server (<https://www.w3.org/TR/webauthn-3/>, 7.1 and 7.2).
//!
//! Short because of what is not asked for. No attestation, which would say who
//! made the authenticator: any will do. So nothing vouches for a new passkey
//! but the page that made it, and the browser can be taken at its word for
//! what the public key is, rather than it being dug out of CBOR here. The
//! signature counter is ignored: passkeys that sync leave it at 0.

use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::{Context as _, Result, anyhow, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::hmac;
use rustls::pki_types::{SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use url::Url;
use webpki::RawPublicKeyEntity;

use crate::secret;

/// How long a page with a passkey button on it can be left open.
const CHALLENGE_LIFE: i64 = 60 * 60;

/// The kinds of key asked for, by their COSE numbers, best first. ES256 is what
/// phones and password managers make; RS256 is for Windows Hello.
pub const ALGORITHMS: [i64; 2] = [-7, -257];

fn algorithm(number: i64) -> Option<&'static dyn SignatureVerificationAlgorithm> {
    match number {
        -7 => Some(webpki::ring::ECDSA_P256_SHA256),
        -257 => Some(webpki::ring::RSA_PKCS1_2048_8192_SHA256),
        _ => None,
    }
}

/// What a challenge is for. One handed out for one thing is no good for another.
#[derive(Clone, Copy)]
pub enum For<'a> {
    SignIn,
    /// Another passkey, for this account.
    Account(&'a str),
    /// A first one, with this invite.
    Invite(&'a str),
    /// A new one, with this link back into an account.
    Recovery(&'a str),
}

/// A passkey as it is stored.
#[derive(Clone, Debug, PartialEq)]
pub struct Key {
    /// What the authenticator calls it, in base64url.
    pub credential: String,
    /// SubjectPublicKeyInfo, in DER.
    pub public_key: Vec<u8>,
    pub algorithm: i64,
}

/// Who a passkey is kept by, from the id that is in what it makes. They are
/// from <https://github.com/passkeydeveloper/passkey-authenticator-aaguids>,
/// and only the ones somebody here might have. Nothing vouches for it, so it is
/// good for a name and no more.
const KEEPERS: [(&str, &str); 16] = [
    ("d548826e79b4db40a3d811116f7e8349", "Bitwarden"),
    ("bada5566a7aa401fbd9645619a55120d", "1Password"),
    (
        "ea9b8d664d011d213ce4b6b48cb575d4",
        "Google Password Manager",
    ),
    ("fbfc3007154e4ecc8c0b6e020557d7bd", "Apple Passwords"),
    ("dd4ec289e01d41c9bb8970fa845d4bf2", "Apple Passwords"),
    (
        "d345266801fd4c12926c83a4204853aa",
        "Microsoft Password Manager",
    ),
    ("08987058cadc4b81b6e130de50dcbe96", "Windows Hello"),
    ("9ddd1817af5a4672a2b93e3dd95000a9", "Windows Hello"),
    ("6028b017b1d44c02b4b3afcdafc96bb2", "Windows Hello"),
    ("53414d53554e47000000000000000000", "Samsung Pass"),
    ("50726f746f6e5061737350726f746f6e", "Proton Pass"),
    ("531126d6e717415c93203d9aa6981239", "Dashlane"),
    ("b84e404815dc4dd08640f4f60813c8af", "NordPass"),
    ("b78a0a556ef8d246a042ba0f6d55050c", "LastPass"),
    ("fdb141b25d84443e8a354698c205a502", "KeePassXC"),
    ("eaecdef21c3156348639f1cbd9c00a08", "KeePassDX"),
];

/// What the page sends back once the browser has made a passkey.
#[derive(Deserialize)]
pub struct Made {
    /// The secret of the link that let them, if they are not signed in.
    #[serde(rename = "t", default)]
    pub ticket: String,
    credential: String,
    client_data: String,
    auth_data: String,
    public_key: String,
    algorithm: i64,
}

impl Made {
    /// What keeps it, if it says and is one we know.
    pub fn keeper(&self) -> Option<&'static str> {
        let auth_data = decode(&self.auth_data).ok()?;
        // After the site, the flags and the counter.
        let id = hex::encode(auth_data.get(37..53)?);
        KEEPERS
            .iter()
            .find(|(i, _)| *i == id)
            .map(|(_, name)| *name)
    }
}

/// What the page sends back once the browser has signed with one.
#[derive(Deserialize)]
pub struct Signed {
    pub credential: String,
    client_data: String,
    auth_data: String,
    signature: String,
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: bool,
}

pub struct Passkeys {
    /// The host a passkey belongs to: this one, not its parent domain, so that
    /// no other app on it can ask for one.
    pub rp_id: String,
    origin: String,
    /// Challenges are signed rather than stored, so that showing a page costs
    /// nothing. Made anew with each process: a page from before a restart has
    /// to be loaded again.
    key: hmac::Key,
    /// Challenges that have signed someone in, until they expire: each does
    /// once. Only ever added to by somebody with an account.
    spent: Mutex<HashMap<String, i64>>,
}

impl Passkeys {
    pub fn new(public_url: &Url) -> Passkeys {
        Passkeys {
            rp_id: public_url.host_str().unwrap_or_default().to_string(),
            origin: public_url.origin().ascii_serialization(),
            key: hmac::Key::new(hmac::HMAC_SHA256, &secret::random::<32>()),
            spent: Mutex::default(),
        }
    }

    /// Something for an authenticator to sign: when it expires, random bytes,
    /// and a MAC over both and what it is for.
    pub fn challenge(&self, what: For, now: i64) -> String {
        let mut bytes = (now + CHALLENGE_LIFE).to_be_bytes().to_vec();
        bytes.extend(secret::random::<16>());
        let tag = hmac::sign(&self.key, &message(what, &bytes));
        bytes.extend(tag.as_ref());
        URL_SAFE_NO_PAD.encode(bytes)
    }

    /// When `challenge` expires, if it is one of ours, for this, and has not.
    fn check_challenge(&self, what: For, challenge: &str, now: i64) -> Result<i64> {
        let bytes = decode(challenge)?;
        let (body, tag) = bytes.split_at_checked(24).context("a short challenge")?;
        hmac::verify(&self.key, &message(what, body), tag)
            .map_err(|_| anyhow!("not our challenge"))?;
        let expires = i64::from_be_bytes(body[..8].try_into().expect("8 bytes"));
        ensure!(now < expires, "an expired challenge");
        Ok(expires)
    }

    /// The checks that making and using one share. When the challenge expires.
    fn check(
        &self,
        what: For,
        kind: &str,
        client_data: &[u8],
        auth_data: &[u8],
        now: i64,
    ) -> Result<(String, i64)> {
        let client: ClientData = serde_json::from_slice(client_data).context("client data")?;
        ensure!(client.kind == kind, "a {:?}, not a {kind}", client.kind);
        // The browser writes this, and it is what makes a passkey no use to a
        // page that only looks like this one.
        ensure!(client.origin == self.origin, "from {:?}", client.origin);
        ensure!(!client.cross_origin, "from a frame in another site");
        let expires = self.check_challenge(what, &client.challenge, now)?;

        let (rp, rest) = auth_data
            .split_at_checked(32)
            .context("short authenticator data")?;
        ensure!(
            rp == Sha256::digest(&self.rp_id).as_slice(),
            "for another site"
        );
        let flags = *rest.first().context("short authenticator data")?;
        ensure!(flags & PRESENT != 0, "nobody was there");
        // The passkey is the only factor, so having the phone is not enough:
        // it takes the finger, face or PIN that unlocks it.
        ensure!(flags & VERIFIED != 0, "nobody was verified");
        Ok((client.challenge, expires))
    }

    /// The passkey a browser has just made, to be stored.
    pub fn made(&self, what: For, made: &Made, now: i64) -> Result<Key> {
        let auth_data = decode(&made.auth_data)?;
        let client_data = decode(&made.client_data)?;
        self.check(what, "webauthn.create", &client_data, &auth_data, now)?;

        // After the flags, a counter and the model: the credential's length and id.
        ensure!(auth_data[32] & HAS_CREDENTIAL != 0, "no credential");
        let id = auth_data.get(53..).and_then(|rest| {
            let (len, rest) = rest.split_first_chunk::<2>()?;
            rest.get(..u16::from_be_bytes(*len).into())
        });
        let id = id.context("short credential")?;
        ensure!(!id.is_empty() && id.len() <= 1023, "a bad credential id");
        ensure!(decode(&made.credential)? == id, "two credential ids");

        let public_key = decode(&made.public_key)?;
        algorithm(made.algorithm).with_context(|| format!("algorithm {}", made.algorithm))?;
        RawPublicKeyEntity::try_from(&SubjectPublicKeyInfoDer::from(&public_key[..]))
            .context("public key")?;
        Ok(Key {
            credential: URL_SAFE_NO_PAD.encode(id),
            public_key,
            algorithm: made.algorithm,
        })
    }

    /// Fails unless `signed` proves whoever sent it holds `key`, just now.
    pub fn signed(&self, key: &Key, signed: &Signed, now: i64) -> Result<()> {
        let auth_data = decode(&signed.auth_data)?;
        let client_data = decode(&signed.client_data)?;
        let (challenge, expires) =
            self.check(For::SignIn, "webauthn.get", &client_data, &auth_data, now)?;

        let mut message = auth_data;
        message.extend(Sha256::digest(&client_data));
        verify(key, &message, &decode(&signed.signature)?)?;

        let mut spent = self.spent.lock().expect("nothing panics holding it");
        spent.retain(|_, expires| *expires > now);
        ensure!(
            spent.insert(challenge, expires).is_none(),
            "a challenge used twice"
        );
        Ok(())
    }
}

const PRESENT: u8 = 1;
const VERIFIED: u8 = 1 << 2;
const HAS_CREDENTIAL: u8 = 1 << 6;

fn message(what: For, body: &[u8]) -> Vec<u8> {
    let (kind, about) = match what {
        For::SignIn => (0, ""),
        For::Account(id) => (1, id),
        For::Invite(token) => (2, token),
        For::Recovery(token) => (3, token),
    };
    // The body is always 24 bytes, so no two of these run together.
    [body, &[kind], about.as_bytes()].concat()
}

fn verify(key: &Key, message: &[u8], signature: &[u8]) -> Result<()> {
    let algorithm = algorithm(key.algorithm).context("a stored key of no known kind")?;
    RawPublicKeyEntity::try_from(&SubjectPublicKeyInfoDer::from(&key.public_key[..]))
        .and_then(|k| k.verify_signature(algorithm, message, signature))
        .context("signature")
}

fn decode(value: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| anyhow!("not base64url"))
}

/// A phone, as far as this service can tell. For tests.
#[cfg(test)]
pub mod fake {
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
    use serde_json::json;

    use super::*;

    pub struct Phone {
        pair: EcdsaKeyPair,
        pub id: Vec<u8>,
        pub rp_id: String,
        pub origin: String,
        pub flags: u8,
        /// Says which product it is; zeros from one that would rather not.
        pub model: [u8; 16],
    }

    pub type Fields = Vec<(&'static str, String)>;

    impl Phone {
        pub fn new(origin: &str) -> Phone {
            let rng = SystemRandom::new();
            let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
            Phone {
                pair: EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap(),
                id: secret::random::<20>().to_vec(),
                rp_id: origin.split("//").nth(1).unwrap().to_string(),
                origin: origin.to_string(),
                flags: PRESENT | VERIFIED,
                model: [0; 16],
            }
        }

        fn client_data(&self, kind: &str, challenge: &str) -> Vec<u8> {
            json!({"type": kind, "challenge": challenge, "origin": self.origin})
                .to_string()
                .into_bytes()
        }

        fn auth_data(&self, flags: u8) -> Vec<u8> {
            let rp = Sha256::digest(&self.rp_id);
            [rp.as_slice(), &[self.flags | flags], &[0; 4]].concat()
        }

        /// What the page would send having made a passkey.
        pub fn make(&self, challenge: &str) -> Fields {
            let len = u16::try_from(self.id.len()).unwrap().to_be_bytes();
            let mut auth_data = self.auth_data(HAS_CREDENTIAL);
            auth_data.extend([&self.model, &len[..], &self.id].concat());
            // What comes before the point, for every P-256 key.
            let mut spki =
                hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
            spki.extend(self.pair.public_key().as_ref());
            let client_data = self.client_data("webauthn.create", challenge);
            vec![
                ("credential", URL_SAFE_NO_PAD.encode(&self.id)),
                ("client_data", URL_SAFE_NO_PAD.encode(client_data)),
                ("auth_data", URL_SAFE_NO_PAD.encode(auth_data)),
                ("public_key", URL_SAFE_NO_PAD.encode(spki)),
                ("algorithm", "-7".into()),
            ]
        }

        /// What the page would send having signed with it.
        pub fn sign(&self, challenge: &str) -> Fields {
            let auth_data = self.auth_data(0);
            let client_data = self.client_data("webauthn.get", challenge);
            let message = [&auth_data[..], &Sha256::digest(&client_data)].concat();
            let signature = self.pair.sign(&SystemRandom::new(), &message).unwrap();
            vec![
                ("credential", URL_SAFE_NO_PAD.encode(&self.id)),
                ("client_data", URL_SAFE_NO_PAD.encode(client_data)),
                ("auth_data", URL_SAFE_NO_PAD.encode(auth_data)),
                ("signature", URL_SAFE_NO_PAD.encode(signature)),
            ]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{Fields, Phone};
    use super::*;

    const ORIGIN: &str = "https://accounts.test";

    fn parse<T: serde::de::DeserializeOwned>(fields: Fields) -> T {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        let uri = format!("/?{form}").parse().unwrap();
        axum::extract::Query::try_from_uri(&uri).unwrap().0
    }

    struct Setup {
        keys: Passkeys,
        phone: Phone,
    }

    impl Setup {
        fn new() -> Setup {
            Setup {
                keys: Passkeys::new(&ORIGIN.parse().unwrap()),
                phone: Phone::new(ORIGIN),
            }
        }

        fn make(&self, now: i64) -> Result<Key> {
            let what = For::Account("sam");
            let made = self.phone.make(&self.keys.challenge(what, 0));
            self.keys.made(what, &parse(made), now)
        }

        fn sign(&self, key: &Key, now: i64) -> Result<()> {
            let signed = self.phone.sign(&self.keys.challenge(For::SignIn, 0));
            self.keys.signed(key, &parse(signed), now)
        }
    }

    #[test]
    fn a_passkey_that_was_made_signs_in() {
        let t = Setup::new();
        let key = t.make(0).unwrap();
        assert_eq!(key.credential, URL_SAFE_NO_PAD.encode(&t.phone.id));
        t.sign(&key, CHALLENGE_LIFE - 1).unwrap();
        // Somebody else's, under the same name.
        let other = Setup::new().make(0).unwrap();
        assert!(t.sign(&other, 0).is_err());
    }

    #[test]
    fn a_challenge_is_ours_recent_and_used_once() {
        let t = Setup::new();
        let key = t.make(0).unwrap();
        assert!(t.make(CHALLENGE_LIFE).is_err());
        assert!(t.sign(&key, CHALLENGE_LIFE).is_err());

        let challenge = t.keys.challenge(For::SignIn, 0);
        let signed = || parse(t.phone.sign(&challenge));
        t.keys.signed(&key, &signed(), 0).unwrap();
        assert!(t.keys.signed(&key, &signed(), 0).is_err());
        // Signed again, as it would be by somebody who had captured the page.
        assert!(Setup::new().keys.signed(&key, &signed(), 0).is_err());
        for bad in ["", "AAAA", "*", &challenge[..challenge.len() - 1]] {
            assert!(t.keys.signed(&key, &parse(t.phone.sign(bad)), 0).is_err());
        }
    }

    #[test]
    fn a_challenge_is_for_one_thing() {
        let t = Setup::new();
        let all = [
            For::SignIn,
            For::Account("a"),
            For::Account("b"),
            For::Invite("a"),
            For::Recovery("a"),
        ];
        for (i, from) in all.into_iter().enumerate() {
            for (j, to) in all.into_iter().enumerate() {
                let made = parse(t.phone.make(&t.keys.challenge(from, 0)));
                assert_eq!(t.keys.made(to, &made, 0).is_ok(), i == j, "{i} {j}");
            }
        }
    }

    #[test]
    fn another_site_or_an_unverified_person_is_refused() {
        let good = Setup::new();
        let key = good.make(0).unwrap();
        let wrong: [fn(&mut Phone); 5] = [
            |p| p.origin = "https://evil.test".into(),
            |p| p.origin = "http://accounts.test".into(),
            |p| p.rp_id = "test".into(),
            |p| p.flags = PRESENT,
            |p| p.flags = VERIFIED,
        ];
        let mut t = good;
        for (i, spoil) in wrong.into_iter().enumerate() {
            let (rp_id, origin) = (t.phone.rp_id.clone(), t.phone.origin.clone());
            spoil(&mut t.phone);
            assert!(t.make(0).is_err(), "{i}");
            assert!(t.sign(&key, 0).is_err(), "{i}");
            (t.phone.rp_id, t.phone.origin) = (rp_id, origin);
            t.phone.flags = PRESENT | VERIFIED;
            t.sign(&key, 0).unwrap();
        }
    }

    #[test]
    fn a_tampered_answer_is_refused() {
        let t = Setup::new();
        let key = t.make(0).unwrap();
        let other = || URL_SAFE_NO_PAD.encode(b"something else");
        for i in 0..5 {
            let mut made = t.phone.make(&t.keys.challenge(For::SignIn, 0));
            made[i].1 = if i == 4 { "-8".into() } else { other() };
            assert!(t.keys.made(For::SignIn, &parse(made), 0).is_err(), "{i}");
        }
        for i in 1..4 {
            let mut signed = t.phone.sign(&t.keys.challenge(For::SignIn, 0));
            signed[i].1 = other();
            assert!(t.keys.signed(&key, &parse(signed), 0).is_err(), "{i}");
        }
        // Making one is not signing with one.
        let challenge = t.keys.challenge(For::SignIn, 0);
        let mut mixed = t.phone.sign(&challenge);
        mixed[1].1 = t.phone.make(&challenge)[1].1.clone();
        assert!(t.keys.signed(&key, &parse(mixed), 0).is_err());
    }

    /// From openssl, since ring does not make RSA keys.
    #[test]
    fn windows_hello_signs_with_rsa() {
        let mut key = Key {
            credential: String::new(),
            public_key: decode(SPKI).unwrap(),
            algorithm: -257,
        };
        const SPKI: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuC8P8yjboqg_g4uKKJRqzNvallHvL-\
                    ORKT8VsUrQHyPRb0pBSJnBpobUqgSNLw_jCG1bqaAGHuxoGkglL-kgufZvLKjtexyucGNprUys26\
                    fauxUojnhSYq89rp6ZTuU7JK1glk37n-3KERylqXuuU_R3jBhpp4ZHKeY-ixKRKCvQaAyYl709yy\
                    XTyiS8WJ1cFK_O7_hC0l-vU31nk94jioe6di8TXMAYRqnpp9pfZjChfTJap-Ketv7VytALzaLmtO\
                    y7nSUXB4PBXn7KS9mqpAKL7qe41Tr9WDP7k8zs9cQR9-YcNdCy7V7T-\
                    zDMk3M4dICIk0aS3hVSlEpqmWbVIQIDAQAB";
        const SIGNATURE: &str = "kAjQPUOOFxqnmRuy0lGKowktq3irMgKTKWBBHxxHWOhKMcN-0i3Ev7TEo3zwAffAXn6-\
                    5RW4APx1VRgG1pmjJ3hijV4DPFrhRE5AlRmTrMAVtI4OXmfiFxzqojXJgrzupos3Lx2lzzLyKNPu\
                    _jakn_2wsHo5S7TduuTynwQJ8EmsQTFwb-GMr9V-\
                    bW7bOWhcy2OQnlP0rd4Hi__hN7_o7zUA5nReInyxNUN35Ioq_fu7foAf1M4hMNQNjPZp9KabcyBW\
                    1cbQ3QZYSgnc_hqt4tGzcJTl_HJ2OmDnsFizEYfqskDuNwmXv5UUDyFkF4DI0T25PJyuSmIv8Sk0\
                    Bi0Lpw";
        let signature = decode(SIGNATURE).unwrap();
        verify(&key, b"signed by Windows", &signature).unwrap();
        assert!(verify(&key, b"signed by nobody", &signature).is_err());
        key.algorithm = -7;
        assert!(verify(&key, b"signed by Windows", &signature).is_err());
    }
}
