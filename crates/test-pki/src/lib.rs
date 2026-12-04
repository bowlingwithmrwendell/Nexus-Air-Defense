//! Throwaway test PKI — **test builds only** (E-1, #58).
//!
//! Every call to [`TestPki::generate`] makes a brand-new certificate authority and a set of
//! virtual cards, with fresh keys, in memory. Nothing is stored in the repository: no private
//! key and no certificate is ever committed (G-4, R-3).
//!
//! | Name           | What it is                                         | A card check must… |
//! |----------------|----------------------------------------------------|--------------------|
//! | `ca`           | Test CA (self-signed, signs everything below)      | trust it as root   |
//! | `operator`     | Operator card, valid now                           | accept             |
//! | `supervisor`   | On-site supervisor card, valid now (A-5 co-sign)   | accept             |
//! | `engineer`     | Engineer card, valid now (A-11)                    | accept             |
//! | `expired`      | Operator card that expired yesterday               | refuse             |
//! | `wrong_issuer` | Operator card signed by a different, rogue CA      | refuse             |
//! | `revoked`      | Operator card listed in the revocation list        | refuse             |
//! | `crl`          | Revocation list signed by the test CA              | apply before use   |
//!
//! Example (Rust test):
//!
//! ```
//! let pki = nexus_test_pki::TestPki::generate().unwrap();
//! assert!(pki.operator.cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
//! assert!(pki.revoked_serials().contains(&pki.revoked.serial));
//! ```
//!
//! Example (harness, or by hand): `cargo run -p nexus-test-pki -- --out /tmp/nad-pki`
//! writes the same set as PEM files plus `manifest.json`.
//!
//! A-11: every card also names its site in the subject's locality (`L`), [`TEST_SITE`] unless a
//! test asks for another one or for none ([`TestPki::issue_card_at`]). Service certificates
//! name a site only when asked ([`TestPki::issue_service_cert_at`]).
//!
//! Every certificate made here carries [`TEST_CA_ORGANIZATION`]; a normal (production) build
//! refuses all of them (`nexus_security::issuer`). This crate must only ever be a
//! dev-dependency or a test tool; CI fails if a service depends on it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair,
    KeyUsagePurpose, RevocationReason, RevokedCertParams, SanType, SerialNumber,
};
use serde_json::json;
use time::{Duration, OffsetDateTime};

/// Organization name on every certificate made here. Must match
/// `nexus_security::issuer::TEST_CA_ORGANIZATION` (checked by a test).
/// How long each revocation list stays valid (ADR-006, A-7c): 72 h of isolation plus a 6 h
/// margin, the same as the real CA is set to. Test cards are valid longer than this.
pub const CRL_VALIDITY_HOURS: i64 = 78;

pub const TEST_CA_ORGANIZATION: &str = "Nexus Air Defense TEST CA - test builds only";

/// A-11: the site every test card belongs to unless a test asks otherwise (certificate `L`).
pub const TEST_SITE: &str = "EDGE-US-SW-04";
/// A-11: a second site, for "another site's card gets nothing" tests.
pub const OTHER_TEST_SITE: &str = "EDGE-US-SE-02";

/// Error from the test PKI.
pub type Error = rcgen::Error;

/// A virtual card or CA: its certificate and its private key, both generated this run.
#[derive(Clone)]
pub struct TestCert {
    /// Short name, also used for file names: `operator`, `revoked`, …
    pub name: &'static str,
    /// Card role (`operator`, `supervisor`, `engineer`, `service`), or `ca`.
    pub role: &'static str,
    pub cert_der: Vec<u8>,
    pub cert_pem: String,
    /// PKCS#8 private key. Lives in memory; written only to a test-run directory.
    pub key_pem: String,
    /// Serial number, big-endian bytes as encoded in the certificate.
    pub serial: Vec<u8>,
}

impl std::fmt::Debug for TestCert {
    // Never print the private key, even in a failing test's output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestCert")
            .field("name", &self.name)
            .field("role", &self.role)
            .field("serial", &hex(&self.serial))
            .finish_non_exhaustive()
    }
}

/// One complete, freshly generated test PKI.
pub struct TestPki {
    pub ca: TestCert,
    pub operator: TestCert,
    pub supervisor: TestCert,
    /// A-11: an engineer at [`TEST_SITE`].
    pub engineer: TestCert,
    pub expired: TestCert,
    pub wrong_issuer: TestCert,
    pub revoked: TestCert,
    /// The rogue CA that signed `wrong_issuer` (not trusted by anything).
    pub rogue_ca: TestCert,
    /// Revocation list signed by `ca`, listing `revoked`.
    pub crl_der: Vec<u8>,
    pub crl_pem: String,
    issuer: CertifiedIssuer<'static, KeyPair>,
    revoked_serials: Vec<Vec<u8>>,
}

impl std::fmt::Debug for TestPki {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestPki")
            .field("ca", &self.ca)
            .field(
                "revoked_serials",
                &self
                    .revoked_serials
                    .iter()
                    .map(|s| hex(s))
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl TestPki {
    /// Makes a brand-new CA, cards and revocation list. Each call uses new keys.
    pub fn generate() -> Result<Self, Error> {
        let now = OffsetDateTime::now_utc();

        let (ca, issuer) = new_ca("ca", "NAD Test CA", now)?;
        let (rogue_ca, rogue_issuer) = new_ca("rogue_ca", "NAD Rogue CA (not trusted)", now)?;

        let valid = (now - Duration::minutes(5), now + Duration::days(7));
        let operator = card(&issuer, "operator", "operator", "Test Operator 01", valid)?;
        let supervisor = card(
            &issuer,
            "supervisor",
            "supervisor",
            "Test Supervisor 01",
            valid,
        )?;
        let engineer = card(&issuer, "engineer", "engineer", "Test Engineer 01", valid)?;
        let expired = card(
            &issuer,
            "expired",
            "operator",
            "Test Operator 02 (expired)",
            (now - Duration::days(2), now - Duration::days(1)),
        )?;
        let wrong_issuer = card(
            &rogue_issuer,
            "wrong_issuer",
            "operator",
            "Test Operator 03 (wrong issuer)",
            valid,
        )?;
        let revoked = card(
            &issuer,
            "revoked",
            "operator",
            "Test Operator 04 (revoked)",
            valid,
        )?;

        let revoked_serials = vec![revoked.serial.clone()];
        let crl = sign_crl(&issuer, &revoked_serials, now)?;

        Ok(Self {
            ca,
            operator,
            supervisor,
            engineer,
            expired,
            wrong_issuer,
            revoked,
            rogue_ca,
            crl_der: crl.der().to_vec(),
            crl_pem: crl.pem()?,
            issuer,
            revoked_serials,
        })
    }

    /// Serials listed in [`TestPki::crl_der`].
    pub fn revoked_serials(&self) -> &[Vec<u8>] {
        &self.revoked_serials
    }

    /// Issues one more card from the test CA, valid now (for stories that need extra users).
    pub fn issue_card(
        &self,
        name: &'static str,
        role: &'static str,
        common_name: &str,
    ) -> Result<TestCert, Error> {
        let now = OffsetDateTime::now_utc();
        card(
            &self.issuer,
            name,
            role,
            common_name,
            (now - Duration::minutes(5), now + Duration::days(1)),
        )
    }

    /// A-11: one more card, valid now, at `site` (`None`: a card that names no site). `role`
    /// becomes the certificate's one OU.
    pub fn issue_card_at(
        &self,
        name: &'static str,
        role: &'static str,
        common_name: &str,
        site: Option<&str>,
    ) -> Result<TestCert, Error> {
        let now = OffsetDateTime::now_utc();
        let validity = (now - Duration::minutes(5), now + Duration::days(1));
        let units: &[&str] = &[role];
        card_with(
            &self.issuer,
            name,
            role,
            common_name,
            units,
            site.as_slice(),
            validity,
        )
    }

    /// A-11: a card naming these OUs and sites (up to two of each), for tests of ambiguous
    /// cards, which a card check must refuse. `name` is only a label.
    pub fn issue_card_with_attributes(
        &self,
        name: &'static str,
        common_name: &str,
        units: &[&str],
        sites: &[&str],
    ) -> Result<TestCert, Error> {
        let now = OffsetDateTime::now_utc();
        let validity = (now - Duration::minutes(5), now + Duration::days(1));
        card_with(
            &self.issuer,
            name,
            "mixed",
            common_name,
            units,
            sites,
            validity,
        )
    }

    /// Issues one more card valid from `not_before` to `not_after` (Unix seconds). HZ-2 (#380):
    /// a batch of cards that all expire the same day, and the renewed cards a test CA returns.
    pub fn issue_card_valid(
        &self,
        name: &'static str,
        role: &'static str,
        common_name: &str,
        not_before: i64,
        not_after: i64,
    ) -> Result<TestCert, Error> {
        let at = |s: i64| OffsetDateTime::from_unix_timestamp(s).map_err(|_| Error::Time);
        card(
            &self.issuer,
            name,
            role,
            common_name,
            (at(not_before)?, at(not_after)?),
        )
    }

    /// Issues a service certificate from the test CA, valid now, for a server or a link between
    /// services (E-3: NATS hub and leaf). It names `localhost` and `127.0.0.1`, and works for
    /// both sides of mutual TLS (server and client authentication).
    pub fn issue_service_cert(
        &self,
        name: &'static str,
        common_name: &str,
    ) -> Result<TestCert, Error> {
        // No site: these certificates are links between services (E-3), and the bus maps each
        // one to its account by its exact subject (`verify_and_map`), which must not change.
        self.issue_service_cert_at(name, common_name, None)
    }

    /// A-11: a service certificate (as [`TestPki::issue_service_cert`]) at `site`. Its common
    /// name is the service's identity: only the names in `nexus_security::authz::SERVICES`
    /// hold an action, e.g. `svc-edge-ha`.
    pub fn issue_service_cert_at(
        &self,
        name: &'static str,
        common_name: &str,
        site: Option<&str>,
    ) -> Result<TestCert, Error> {
        let now = OffsetDateTime::now_utc();
        let key = KeyPair::generate()?;
        let mut params = base_params(
            common_name,
            &["service"],
            site.as_slice(),
            (now - Duration::minutes(5), now + Duration::days(1)),
        );
        params.subject_alt_names = vec![
            SanType::DnsName("localhost".try_into()?),
            SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        ];
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.use_authority_key_identifier_extension = true;
        let serial = serial_for(&params, &key);
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        let cert = params.signed_by(&key, &self.issuer)?;
        Ok(TestCert {
            name,
            role: "service",
            cert_der: cert.der().to_vec(),
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            serial,
        })
    }

    /// The standard revocation list, but valid for `hours` instead of [`CRL_VALIDITY_HOURS`]
    /// (A-7c tests: a CA still on a short default).
    pub fn crl_valid_for_hours(&self, hours: i64) -> Result<Vec<u8>, Error> {
        Ok(sign_crl_valid_for(
            &self.issuer,
            self.revoked_serials(),
            OffsetDateTime::now_utc(),
            hours,
        )?
        .der()
        .to_vec())
    }

    /// A new revocation list from the test CA listing exactly `serials` (DER), e.g. to test
    /// a revocation pushed during a run (A-6).
    pub fn crl_revoking(&self, serials: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
        Ok(sign_crl(&self.issuer, serials, OffsetDateTime::now_utc())?
            .der()
            .to_vec())
    }

    /// All certificates with their keys, in a fixed order.
    pub fn certs(&self) -> [&TestCert; 8] {
        [
            &self.ca,
            &self.operator,
            &self.supervisor,
            &self.engineer,
            &self.expired,
            &self.wrong_issuer,
            &self.revoked,
            &self.rogue_ca,
        ]
    }

    /// Issues a service certificate (see [`TestPki::issue_service_cert`]) and writes it to
    /// `dir` as `<name>.cert.pem` and `<name>.key.pem` (C-2: the node serving the console in
    /// harness runs). Same rules as [`TestPki::write_to`]: never inside a git working tree,
    /// key readable by the owner only.
    pub fn write_service_cert(
        &self,
        dir: &Path,
        name: &'static str,
        common_name: &str,
    ) -> io::Result<()> {
        let dir = dir.canonicalize()?;
        if let Some(repo) = enclosing_git_repo(&dir) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to write test keys inside the git working tree {}; use a temporary directory",
                    repo.display()
                ),
            ));
        }
        let c = self
            .issue_service_cert(name, common_name)
            .map_err(|e| io::Error::other(e.to_string()))?;
        fs::write(dir.join(format!("{name}.cert.pem")), &c.cert_pem)?;
        write_private(&dir.join(format!("{name}.key.pem")), &c.key_pem)
    }

    /// Writes the set to `dir` as PEM files plus `manifest.json`, and returns the manifest path.
    ///
    /// Refuses a directory inside a git working tree, so keys cannot end up committed.
    /// On Unix, private key files are readable by the owner only (0600).
    pub fn write_to(&self, dir: &Path) -> io::Result<PathBuf> {
        fs::create_dir_all(dir)?;
        let dir = dir.canonicalize()?;
        if let Some(repo) = enclosing_git_repo(&dir) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to write test keys inside the git working tree {}; use a temporary directory",
                    repo.display()
                ),
            ));
        }

        let mut files = serde_json::Map::new();
        for c in self.certs() {
            let cert_file = format!("{}.cert.pem", c.name);
            let key_file = format!("{}.key.pem", c.name);
            fs::write(dir.join(&cert_file), &c.cert_pem)?;
            write_private(&dir.join(&key_file), &c.key_pem)?;
            files.insert(
                c.name.to_string(),
                json!({ "role": c.role, "cert": cert_file, "key": key_file, "serial": hex(&c.serial) }),
            );
        }
        fs::write(dir.join("revocations.crl.pem"), &self.crl_pem)?;

        let manifest = json!({
            "story": "E-1 (#58)",
            "warning": "Throwaway test PKI. Test builds only; a production build refuses every certificate here.",
            "test_ca_organization": TEST_CA_ORGANIZATION,
            "trust_anchor": "ca",
            "certs": files,
            "crl": "revocations.crl.pem",
            "revoked_serials": self.revoked_serials.iter().map(|s| hex(s)).collect::<Vec<_>>(),
        });
        let path = dir.join("manifest.json");
        fs::write(
            &path,
            serde_json::to_string_pretty(&manifest).expect("json"),
        )?;
        Ok(path)
    }
}

fn base_params(
    common_name: &str,
    units: &[&str],
    sites: &[&str],
    (not_before, not_after): (OffsetDateTime, OffsetDateTime),
) -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, TEST_CA_ORGANIZATION);
    // rcgen keeps one value per attribute type, so a second OU or L (ambiguous-card tests
    // only) goes in under its bare OID, which certificate readers treat as the same attribute.
    for (i, unit) in units.iter().take(2).enumerate() {
        let ty = [
            DnType::OrganizationalUnitName,
            DnType::CustomDnType(vec![2, 5, 4, 11]),
        ];
        dn.push(ty[i].clone(), *unit);
    }
    for (i, site) in sites.iter().take(2).enumerate() {
        let ty = [DnType::LocalityName, DnType::CustomDnType(vec![2, 5, 4, 7])];
        dn.push(ty[i].clone(), *site);
    }
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.not_before = not_before;
    params.not_after = not_after;
    params.key_identifier_method = KeyIdMethod::Sha256;
    params
}

fn new_ca(
    name: &'static str,
    common_name: &str,
    now: OffsetDateTime,
) -> Result<(TestCert, CertifiedIssuer<'static, KeyPair>), Error> {
    let key = KeyPair::generate()?;
    let mut params = base_params(
        common_name,
        &["ca"],
        &[],
        (now - Duration::minutes(5), now + Duration::days(30)),
    );
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let serial = serial_for(&params, &key);
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    let key_pem = key.serialize_pem();
    let issuer = CertifiedIssuer::self_signed(params, key)?;
    let cert = TestCert {
        name,
        role: "ca",
        cert_der: issuer.der().to_vec(),
        cert_pem: issuer.pem(),
        key_pem,
        serial,
    };
    Ok((cert, issuer))
}

fn card(
    issuer: &CertifiedIssuer<'static, KeyPair>,
    name: &'static str,
    role: &'static str,
    common_name: &str,
    validity: (OffsetDateTime, OffsetDateTime),
) -> Result<TestCert, Error> {
    card_with(
        issuer,
        name,
        role,
        common_name,
        &[role],
        &[TEST_SITE],
        validity,
    )
}

fn card_with(
    issuer: &CertifiedIssuer<'static, KeyPair>,
    name: &'static str,
    role: &'static str,
    common_name: &str,
    units: &[&str],
    sites: &[&str],
    validity: (OffsetDateTime, OffsetDateTime),
) -> Result<TestCert, Error> {
    let key = KeyPair::generate()?;
    let mut params = base_params(common_name, units, sites, validity);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.use_authority_key_identifier_extension = true;
    let serial = serial_for(&params, &key);
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    let cert = params.signed_by(&key, issuer)?;
    Ok(TestCert {
        name,
        role,
        cert_der: cert.der().to_vec(),
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        serial,
    })
}

fn sign_crl(
    issuer: &CertifiedIssuer<'static, KeyPair>,
    serials: &[Vec<u8>],
    now: OffsetDateTime,
) -> Result<rcgen::CertificateRevocationList, Error> {
    sign_crl_valid_for(issuer, serials, now, CRL_VALIDITY_HOURS)
}

fn sign_crl_valid_for(
    issuer: &CertifiedIssuer<'static, KeyPair>,
    serials: &[Vec<u8>],
    now: OffsetDateTime,
    hours: i64,
) -> Result<rcgen::CertificateRevocationList, Error> {
    CertificateRevocationListParams {
        this_update: now - Duration::minutes(1),
        next_update: now + Duration::hours(hours),
        crl_number: SerialNumber::from_slice(&now.unix_timestamp().to_be_bytes()),
        issuing_distribution_point: None,
        revoked_certs: serials
            .iter()
            .map(|s| RevokedCertParams {
                serial_number: SerialNumber::from_slice(s),
                revocation_time: now - Duration::minutes(1),
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(issuer)
}

/// 16-byte serial from the new key's identifier: unique per key, no extra randomness needed.
/// Top bit cleared and second bit set, so it is positive with no leading zero byte.
fn serial_for(params: &CertificateParams, key: &KeyPair) -> Vec<u8> {
    let mut serial = params.key_identifier(key);
    serial.truncate(16);
    serial[0] = (serial[0] & 0x7f) | 0x40;
    serial
}

fn write_private(path: &Path, contents: &str) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(contents.as_bytes())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)
    }
}

/// The git working tree containing `dir`, if any.
fn enclosing_git_repo(dir: &Path) -> Option<PathBuf> {
    dir.ancestors()
        .find(|d| d.join(".git").exists())
        .map(Path::to_path_buf)
}

/// Lower-case hex, for serials in the manifest and in debug output.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
