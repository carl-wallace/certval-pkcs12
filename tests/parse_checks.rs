//! Tests for what `parse_pkcs12` refuses, how it reports a wrong password, and how it chooses the
//! main certificate. The objects are assembled here because no builder in reach emits them.

use cms::{
    content_info::{CmsVersion, ContentInfo},
    encrypted_data::EncryptedData,
    enveloped_data::EncryptedContentInfo,
};
use const_oid::{
    ObjectIdentifier,
    db::rfc5911::{ID_DATA, ID_ENCRYPTED_DATA},
};
use der::{
    Any, Decode, Encode,
    asn1::{OctetString, SetOfVec},
};
use pkcs5::pbes2::{
    self, AES_256_CBC_OID, Kdf, PBES2_OID, Pbkdf2Params, Pbkdf2Prf, Salt, ScryptParams,
};
use pkcs8::EncryptedPrivateKeyInfo;
use pkcs12::{
    CertBag, PKCS_12_CERT_BAG_OID, PKCS_12_PKCS8_KEY_BAG_OID, PKCS_12_SDSI_CERT_OID,
    PKCS_12_X509_CERT_OID,
    pfx::{Pfx, Version},
    safe_bag::SafeBag,
};
use x509_cert::{Certificate, spki::AlgorithmIdentifierOwned};

use certval_pkcs12::{
    Error, MAX_ITERATION_COUNT, MacAlgorithm, MacDataBuilder, Pkcs12Builder, Pkcs12Contents,
    add_key_id_attr, parse_pkcs12,
};

const PASSWORD: &str = "test";
const KEY: &[u8] = include_bytes!("examples/key.der");
const CERT: &[u8] = include_bytes!("examples/cert.der");
const CA_CERT: &[u8] = include_bytes!("examples/GoodCACert.der");

/// The DER encoding of `value` as an [`Any`].
fn to_any(value: &impl Encode) -> Any {
    Any::from_der(&value.to_der().unwrap()).unwrap()
}

/// A `data` safe holding `bags`.
fn data_safe(bags: Vec<SafeBag>) -> ContentInfo {
    ContentInfo {
        content_type: ID_DATA,
        content: to_any(&OctetString::new(bags.to_der().unwrap()).unwrap()),
    }
}

/// A PFX without MacData whose AuthenticatedSafe holds `safes`.
fn pfx_without_mac(safes: Vec<ContentInfo>) -> Vec<u8> {
    Pfx {
        version: Version::V3,
        auth_safe: ContentInfo {
            content_type: ID_DATA,
            content: to_any(&OctetString::new(safes.to_der().unwrap()).unwrap()),
        },
        mac_data: None,
    }
    .to_der()
    .unwrap()
}

/// PBES2 parameters using `kdf` and AES-256-CBC.
fn pbes2_parameters(kdf: Kdf) -> pbes2::Parameters {
    let encryption = AlgorithmIdentifierOwned {
        oid: AES_256_CBC_OID,
        parameters: Some(to_any(&OctetString::new([0u8; 16]).unwrap())),
    };
    pbes2::Parameters {
        kdf,
        encryption: pbes2::EncryptionScheme::from_der(&encryption.to_der().unwrap()).unwrap(),
    }
}

/// An `encryptedData` safe naming `kdf`, with 16 bytes of meaningless ciphertext.
fn encrypted_safe(kdf: Kdf) -> ContentInfo {
    ContentInfo {
        content_type: ID_ENCRYPTED_DATA,
        content: to_any(&EncryptedData {
            version: CmsVersion::V0,
            enc_content_info: EncryptedContentInfo {
                content_type: ID_DATA,
                content_enc_alg: AlgorithmIdentifierOwned {
                    oid: PBES2_OID,
                    parameters: Some(to_any(&pbes2_parameters(kdf))),
                },
                encrypted_content: Some(OctetString::new([0u8; 16]).unwrap()),
            },
            unprotected_attrs: None,
        }),
    }
}

/// A shrouded key bag naming `kdf`, with 16 bytes of meaningless ciphertext.
fn key_bag(kdf: Kdf) -> SafeBag {
    let encrypted_key = EncryptedPrivateKeyInfo {
        encryption_algorithm: pbes2_parameters(kdf).into(),
        encrypted_data: OctetString::new([0u8; 16]).unwrap(),
    };
    SafeBag {
        bag_id: PKCS_12_PKCS8_KEY_BAG_OID,
        bag_value: encrypted_key.to_der().unwrap(),
        bag_attributes: None,
    }
}

/// A certificate bag of type `cert_id`, with a `localKeyID` if `key_id` is given.
fn cert_bag(cert_id: ObjectIdentifier, cert_der: &[u8], key_id: Option<&[u8]>) -> SafeBag {
    let bag_attributes = key_id.map(|key_id| {
        let mut attributes = SetOfVec::new();
        add_key_id_attr(&mut attributes, key_id).unwrap();
        attributes
    });
    SafeBag {
        bag_id: PKCS_12_CERT_BAG_OID,
        bag_value: CertBag {
            cert_id,
            cert_value: OctetString::new(cert_der).unwrap(),
        }
        .to_der()
        .unwrap(),
        bag_attributes,
    }
}

/// An `encryptedData` safe with a certificate, then a `data` safe with the key, from the builder.
/// The key carries a `localKeyID` if `key_id` is given.
fn builder_safes(key_id: Option<&[u8]>) -> Vec<ContentInfo> {
    let mut builder = Pkcs12Builder::new();
    builder.omit_mac().iterations(Some(2048)).unwrap();
    if let Some(key_id) = key_id {
        let mut attributes = SetOfVec::new();
        add_key_id_attr(&mut attributes, key_id).unwrap();
        builder.key_attributes(Some(attributes));
    }
    let p12 = builder
        .build_with_rng(
            &Certificate::from_der(CERT).unwrap(),
            KEY,
            PASSWORD,
            &mut rand::rng(),
        )
        .unwrap();
    let pfx = Pfx::from_der(&p12).unwrap();
    certval_pkcs12::asn1_utils::get_auth_safes(&pfx.auth_safe.content).unwrap()
}

/// Parses an object with the given certificate bags and a key with the given `localKeyID`.
fn parse_with_cert_bags(
    cert_bags: Vec<SafeBag>,
    key_id: Option<&[u8]>,
) -> Result<Pkcs12Contents, Error> {
    let key_safe = builder_safes(key_id).pop().unwrap();
    parse_pkcs12(
        &pfx_without_mac(vec![data_safe(cert_bags), key_safe]),
        PASSWORD,
    )
}

fn parse_error(der_p12: &[u8], password: &str) -> Error {
    match parse_pkcs12(der_p12, password) {
        Err(e) => e,
        Ok(_) => panic!("parse_pkcs12 accepted an object it should have rejected"),
    }
}

/// scrypt with a cost low enough that deriving a key with it is quick. Were the KDF run, the error
/// would be a failure to decrypt, not a refusal of the KDF.
fn scrypt() -> Kdf {
    Kdf::Scrypt(ScryptParams {
        salt: Salt::new([0u8; 16]).unwrap(),
        cost_parameter: 1 << 14,
        block_size: 8,
        parallelization: 1,
        key_length: None,
    })
}

fn pbkdf2(iteration_count: u32) -> Kdf {
    Kdf::Pbkdf2(Pbkdf2Params {
        salt: Salt::new([0u8; 16]).unwrap(),
        iteration_count,
        key_length: None,
        prf: Pbkdf2Prf::HmacWithSha256,
    })
}

/// scrypt has no iteration count for `MAX_ITERATION_COUNT` to bound, so it is refused.
#[test]
fn scrypt_is_refused() {
    for p12 in [
        pfx_without_mac(vec![encrypted_safe(scrypt())]),
        pfx_without_mac(vec![data_safe(vec![key_bag(scrypt())])]),
    ] {
        let message = parse_error(&p12, PASSWORD).to_string();
        assert!(message.contains("1.3.6.1.4.1.11591.4.11"), "{message}");
    }
}

#[test]
fn excessive_pbkdf2_iterations_are_refused() {
    let kdf = || pbkdf2(MAX_ITERATION_COUNT + 1);
    for p12 in [
        pfx_without_mac(vec![encrypted_safe(kdf())]),
        pfx_without_mac(vec![data_safe(vec![key_bag(kdf())])]),
    ] {
        let message = parse_error(&p12, PASSWORD).to_string();
        assert!(message.contains("iterations limit"), "{message}");
    }
}

#[test]
fn wrong_password_with_mac() {
    let p12 = Pkcs12Builder::new()
        .iterations(Some(2048))
        .unwrap()
        .build_with_rng(
            &Certificate::from_der(CERT).unwrap(),
            KEY,
            PASSWORD,
            &mut rand::rng(),
        )
        .unwrap();
    assert_eq!(parse_error(&p12, "wrong"), Error::MacVerificationFailed);
}

/// Without a MAC a wrong password shows up as bad padding. About one wrong password in 256 yields
/// good padding by chance and fails later, so several are tried.
#[test]
fn wrong_password_without_mac() {
    let p12 = pfx_without_mac(builder_safes(None));
    assert!(
        (0..8).any(|i| parse_error(&p12, &format!("wrong{i}")) == Error::DecryptionFailed),
        "no wrong password was reported as a failure to decrypt"
    );
}

/// A producer may give every certificate a `localKeyID`, and may put a CA first.
#[test]
fn main_certificate_is_the_one_with_the_keys_id() {
    let contents = parse_with_cert_bags(
        vec![
            cert_bag(PKCS_12_X509_CERT_OID, CA_CERT, Some(b"ca")),
            cert_bag(PKCS_12_X509_CERT_OID, CERT, Some(b"leaf")),
        ],
        Some(b"leaf"),
    )
    .unwrap();
    assert!(contents.certificate.der == CERT);
    assert_eq!(contents.additional_certificates.len(), 1);
    assert!(contents.additional_certificates[0].der == CA_CERT);
}

/// With no certificate matching the key's `localKeyID`, or no ID on the key, the first certificate
/// with any `localKeyID` is chosen.
#[test]
fn main_certificate_falls_back_to_the_first_with_an_id() {
    for key_id in [None, Some(b"other".as_slice())] {
        let contents = parse_with_cert_bags(
            vec![
                cert_bag(PKCS_12_X509_CERT_OID, CA_CERT, None),
                cert_bag(PKCS_12_X509_CERT_OID, CERT, Some(b"leaf")),
            ],
            key_id,
        )
        .unwrap();
        assert!(contents.certificate.der == CERT);
    }
}

#[test]
fn certificate_bag_of_another_type_is_refused() {
    let result = parse_with_cert_bags(vec![cert_bag(PKCS_12_SDSI_CERT_OID, CERT, None)], None);
    let message = match result {
        Err(e) => e.to_string(),
        Ok(_) => panic!("an sdsiCertificate was returned as an X.509 certificate"),
    };
    assert!(message.contains("certificate type"), "{message}");
}

/// A caller can put a MAC on a PFX that has none, such as one it assembled or one whose MAC it
/// removed.
#[test]
fn mac_can_be_added_to_a_pfx_without_one() {
    let p12 = pfx_without_mac(builder_safes(None));
    assert!(!parse_pkcs12(&p12, PASSWORD).unwrap().mac_verified);

    let mut pfx = Pfx::from_der(&p12).unwrap();
    let content = OctetString::from_der(&pfx.auth_safe.content.to_der().unwrap()).unwrap();
    let mut mac_builder = MacDataBuilder::new_with_salt(MacAlgorithm::HmacSha256, vec![1; 16]);
    mac_builder.iterations(Some(2048)).unwrap();
    pfx.mac_data = Some(mac_builder.build(PASSWORD, content.as_bytes()).unwrap());

    let contents = parse_pkcs12(&pfx.to_der().unwrap(), PASSWORD).unwrap();
    assert!(contents.mac_verified);
    assert_eq!(*contents.key_der, KEY);
}

#[test]
fn mac_data_builder_reports_whether_it_has_a_salt() {
    let mut mac_builder = MacDataBuilder::new(MacAlgorithm::HmacSha256);
    assert!(!mac_builder.has_salt());
    mac_builder.salt(Some(vec![1; 16]));
    assert!(mac_builder.has_salt());
}

/// RFC 4231 test case 2, and the NULL parameters of the digest algorithms.
#[test]
fn mac_algorithm_hmac_and_parameters() {
    let mac = MacAlgorithm::HmacSha256
        .compute_hmac(b"Jefe", b"what do ya want for nothing?")
        .unwrap();
    let expected =
        hex_literal::hex!("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    assert_eq!(mac, expected);
    assert_eq!(MacAlgorithm::HmacSha256.parameters(), [0x05, 0x00]);
}
