//! What the launcher needs to know about a certificate: who it is for, who issued it, until when,
//! whether it may be used for logon, and its SHA-256 fingerprint (the profile key).

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use x509_cert::der::{
	asn1::ObjectIdentifier as Oid,
	pem::{self, LineEnding},
	Any, Decode, Encode, Tag, Tagged,
};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, SubjectAltName};
use x509_cert::name::Name;
use x509_cert::Certificate;
use zeroize::Zeroizing;

const CN: Oid = Oid::new_unwrap("2.5.4.3");
const EMAIL: Oid = Oid::new_unwrap("1.2.840.113549.1.9.1");
const SAN: Oid = Oid::new_unwrap("2.5.29.17");
const EKU: Oid = Oid::new_unwrap("2.5.29.37");
const BASIC_CONSTRAINTS: Oid = Oid::new_unwrap("2.5.29.19");
const UPN: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.20.2.3");
const CLIENT_AUTH: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.3.2");
const SMARTCARD_LOGON: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.20.2.2");

pub fn pem(label: &str, der: &[u8]) -> Zeroizing<String> {
	Zeroizing::new(pem::encode_string(label, LineEnding::LF, der).expect("PEM encoding"))
}

/// DER from PEM or DER input (the first certificate in a PEM file).
pub fn der_from_pem_or_der(data: &[u8]) -> Result<Vec<u8>> {
	if let Ok(text) = std::str::from_utf8(data) {
		if let Some(start) = text.find("-----BEGIN CERTIFICATE-----") {
			let end = text[start..]
				.find("-----END CERTIFICATE-----")
				.context("unterminated PEM certificate")?;
			let block = &text[start..start + end + "-----END CERTIFICATE-----".len()];
			let (_, der) = pem::decode_vec(block.as_bytes()).map_err(|e| anyhow::anyhow!("bad PEM certificate: {e}"))?;
			return Ok(der);
		}
	}
	Ok(data.to_vec())
}

fn any_string(v: &Any) -> Option<String> {
	match v.tag() {
		Tag::Utf8String | Tag::PrintableString | Tag::Ia5String | Tag::TeletexString => {
			Some(String::from_utf8_lossy(v.value()).into_owned())
		}
		Tag::BmpString => {
			let u: Vec<u16> = v.value().chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
			Some(String::from_utf16_lossy(&u))
		}
		_ => None,
	}
}

fn name_attr(name: &Name, oid: Oid) -> Option<String> {
	name.0.iter().flat_map(|rdn| rdn.0.iter()).find(|a| a.oid == oid).and_then(|a| any_string(&a.value))
}

pub struct CertInfo {
	pub der: Vec<u8>,
	pub subject: String,
	pub issuer: String,
	pub email: Option<String>,
	pub upn: Option<String>,
	pub not_before: u64,
	pub not_after: u64,
	/// Allowed for TLS client authentication / smart card logon (or no EKU restriction at all).
	pub logon: bool,
	pub is_ca: bool,
}

impl CertInfo {
	pub fn parse(der: &[u8]) -> Result<CertInfo> {
		let c = Certificate::from_der(der).context("not an X.509 certificate")?;
		let tbs = &c.tbs_certificate;
		let subject = name_attr(&tbs.subject, CN).unwrap_or_else(|| tbs.subject.to_string());
		let issuer = name_attr(&tbs.issuer, CN).unwrap_or_else(|| tbs.issuer.to_string());
		let email = name_attr(&tbs.subject, EMAIL);
		let (mut upn, mut logon, mut is_ca) = (None, true, false);
		for ext in tbs.extensions.iter().flatten() {
			let v = ext.extn_value.as_bytes();
			if ext.extn_id == SAN {
				if let Ok(san) = SubjectAltName::from_der(v) {
					for gn in san.0 {
						if let x509_cert::ext::pkix::name::GeneralName::OtherName(on) = gn {
							if on.type_id == UPN {
								upn = any_string(&on.value).or(upn);
							}
						}
					}
				}
			} else if ext.extn_id == EKU {
				if let Ok(eku) = ExtendedKeyUsage::from_der(v) {
					logon = eku.0.iter().any(|o| *o == CLIENT_AUTH || *o == SMARTCARD_LOGON);
				}
			} else if ext.extn_id == BASIC_CONSTRAINTS {
				is_ca = BasicConstraints::from_der(v).map(|b| b.ca).unwrap_or(false);
			}
		}
		Ok(CertInfo {
			der: c.to_der()?,
			subject,
			issuer,
			email,
			upn,
			not_before: tbs.validity.not_before.to_unix_duration().as_secs(),
			not_after: tbs.validity.not_after.to_unix_duration().as_secs(),
			logon,
			is_ca,
		})
	}

	pub fn sha256(&self) -> String {
		hex(&Sha256::digest(&self.der))
	}

	/// AA:BB:... as printed by openssl and Windows
	pub fn sha256_colons(&self) -> String {
		Sha256::digest(&self.der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
	}

	pub fn valid_now(&self) -> bool {
		let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
		self.not_before <= now && now <= self.not_after
	}

	pub fn expires(&self) -> String {
		date(self.not_after)
	}

	pub fn pem(&self) -> Zeroizing<String> {
		pem("CERTIFICATE", &self.der)
	}

	/// One line for lists: "Name, issued by CA, until 2027-03-30"
	pub fn describe(&self) -> String {
		let state = if !self.valid_now() {
			format!("expired {}", self.expires())
		} else {
			format!("until {}", self.expires())
		};
		format!("{}, issued by {}, {}", self.subject, self.issuer, state)
	}
}

pub fn hex(b: &[u8]) -> String {
	b.iter().map(|x| format!("{x:02x}")).collect()
}

/// YYYY-MM-DD from Unix seconds (UTC).
pub fn date(secs: u64) -> String {
	// days since 1970-01-01 to civil date (Howard Hinnant's algorithm)
	let z = (secs / 86400) as i64 + 719468;
	let era = z.div_euclid(146097);
	let doe = z - era * 146097;
	let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	let mp = (5 * doy + 2) / 153;
	let d = doy - (153 * mp + 2) / 5 + 1;
	let m = if mp < 10 { mp + 3 } else { mp - 9 };
	let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
	format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
	#[test]
	fn dates() {
		assert_eq!(super::date(0), "1970-01-01");
		assert_eq!(super::date(1_806_400_746), "2027-03-30");
		assert_eq!(super::date(951_782_400), "2000-02-29");
	}
}
