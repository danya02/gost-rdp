//! CryptoPro key containers (header.key, masks.key, primary.key), as stored on a Rutoken S or
//! exported from the registry. Only GOST R 34.10-2012 256-bit keys on the CryptoPro-A/XchA curve.
//!
//! The private key in primary.key is masked (multiplied by the scalar in masks.key) and encrypted
//! with GOST 28147-89 under a key derived from the container password. header.key carries the
//! first 8 bytes of the public key's X coordinate, which tells a wrong password from a right one,
//! and usually the certificate.
//! Algorithm as in LdDl/esia-potato (cryptopro/extract.go) and kov-serg/get-cpcert.

use anyhow::{bail, Context, Result};
use magma::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use num_bigint::BigUint;
use streebog::{Digest, Streebog256};
use zeroize::Zeroizing;

use crate::ec;

const OID_CRYPTOPRO_A: &[u8] = &[0x2a, 0x85, 0x03, 0x02, 0x02, 0x23, 0x01];
const OID_CRYPTOPRO_XCHA: &[u8] = &[0x2a, 0x85, 0x03, 0x02, 0x02, 0x24, 0x00];
const OID_GOST2012_256_SIGN: &[u8] = &[0x2a, 0x85, 0x03, 0x07, 0x01, 0x01, 0x01, 0x01];
const OID_GOST2012_256_AGREE: &[u8] = &[0x2a, 0x85, 0x03, 0x07, 0x01, 0x01, 0x06, 0x01];

/// The parts of header.key we use.
#[derive(Clone, Debug)]
pub struct Header {
	/// First 8 bytes of the public key's X coordinate, little-endian.
	pub fingerprint: [u8; 8],
	/// DER certificate stored with the key, if any.
	pub cert: Option<Vec<u8>>,
	/// Parameter set OID (DER contents), for the PKCS#8 output.
	paramset: &'static [u8],
}

/// One DER element: (tag, contents, rest). Enough for header.key; no indefinite lengths.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
	let (&tag, b) = b.split_first()?;
	let (&l0, b) = b.split_first()?;
	let (len, b) = match l0 {
		0..=0x7f => (l0 as usize, b),
		0x81 => (*b.first()? as usize, &b[1..]),
		0x82 => ((*b.first()? as usize) << 8 | *b.get(1)? as usize, &b[2..]),
		_ => return None,
	};
	if b.len() < len {
		return None;
	}
	Some((tag, &b[..len], &b[len..]))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
	hay.windows(needle.len()).any(|w| w == needle)
}

impl Header {
	pub fn parse(raw: &[u8]) -> Result<Header> {
		let bad = || anyhow::anyhow!("header.key is not a CryptoPro container header");
		let (t, outer, _) = tlv(raw).ok_or_else(bad)?;
		let (t2, mut fields, _) = tlv(outer).ok_or_else(bad)?;
		if t != 0x30 || t2 != 0x30 {
			return Err(bad());
		}
		let (mut fingerprint, mut cert, mut alg) = (None, None, None);
		while let Some((tag, val, rest)) = tlv(fields) {
			match tag {
				0x30 if alg.is_none() => alg = Some(val),
				0x85 => cert = Some(val.to_vec()),
				0x8a if val.len() == 8 => fingerprint = Some(val.try_into().unwrap()),
				_ => {}
			}
			fields = rest;
		}
		let alg = alg.ok_or_else(bad)?;
		if !contains(alg, OID_GOST2012_256_AGREE) && !contains(alg, OID_GOST2012_256_SIGN) {
			bail!("unsupported key type (only GOST R 34.10-2012 256-bit keys are supported)");
		}
		let paramset = if contains(alg, OID_CRYPTOPRO_XCHA) {
			OID_CRYPTOPRO_XCHA
		} else if contains(alg, OID_CRYPTOPRO_A) {
			OID_CRYPTOPRO_A
		} else {
			bail!("unsupported curve (only CryptoPro-A / XchA are supported)");
		};
		Ok(Header { fingerprint: fingerprint.ok_or_else(bad)?, cert, paramset })
	}
}

fn streebog(parts: &[&[u8]]) -> [u8; 32] {
	let mut h = Streebog256::new();
	for p in parts {
		h.update(p);
	}
	h.finalize().into()
}

/// CryptoPro's password-based key derivation (Streebog-256, HMAC-like rounds).
fn derive_kek(password: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
	// each password byte padded to 4 bytes
	let mut pin = Zeroizing::new(Vec::with_capacity(password.len() * 4));
	for &b in password.as_bytes() {
		pin.extend_from_slice(&[b, 0, 0, 0]);
	}
	let h = Zeroizing::new(streebog(&[salt, &pin]));
	let mut c = Zeroizing::new([0u8; 64]);
	c[..32].copy_from_slice(b"DENEFH028.760246785.IUEFHWUIO.EF");
	let (mut m0, mut m1) = (Zeroizing::new([0u8; 64]), Zeroizing::new([0u8; 64]));
	let rounds = if password.is_empty() { 2 } else { 2000 };
	for _ in 0..rounds {
		for j in 0..64 {
			m0[j] = c[j] ^ 0x36;
			m1[j] = c[j] ^ 0x5c;
		}
		*c = [0; 64];
		c[..32].copy_from_slice(&streebog(&[&m0[..], &h[..], &m1[..], &h[..]]));
	}
	for j in 0..64 {
		m0[j] = c[j] ^ 0x36;
		m1[j] = c[j] ^ 0x5c;
	}
	let t = Zeroizing::new(streebog(&[&m0[..32], salt, &m1[..32], &pin]));
	Zeroizing::new(streebog(&[&t[..]]))
}

/// GOST 28147-89 ECB decryption with the TC26 Z S-box, in the 28147-89 (little-endian) byte
/// order. The magma crate implements GOST R 34.12-2015, the same cipher with big-endian key words
/// and blocks: each 32-bit key word and each 64-bit block gets byte-reversed.
fn gost89_ecb_decrypt(kek: &[u8; 32], data: &mut [u8; 32]) {
	let mut k = Zeroizing::new(*kek);
	k.chunks_mut(4).for_each(|w| w.reverse());
	let cipher = magma::Magma::new(GenericArray::from_slice(&k[..]));
	for block in data.chunks_mut(8) {
		block.reverse();
		cipher.decrypt_block(GenericArray::from_mut_slice(block));
		block.reverse();
	}
}

/// A private key: 32 bytes, little-endian, as in PKCS#8 GOST keys.
pub struct PrivateKey {
	key: Zeroizing<[u8; 32]>,
	paramset: &'static [u8],
	/// Public key as in a certificate's SubjectPublicKey octets: X || Y, little-endian.
	pub public: [u8; 64],
}

/// Decrypts one masks/primary pair. Ok(None) means the password is wrong.
pub fn decrypt(header: &Header, masks: &[u8], primary: &[u8], password: &str) -> Result<Option<PrivateKey>> {
	// masks.key: 30 36 04 20 <mask> 04 0c <salt> 04 04 <check>; primary.key: 30 22 04 20 <key>.
	// Files on a token are zero-padded to their allocated size.
	if masks.len() < 56 || masks[..4] != [0x30, 0x36, 0x04, 0x20] || masks[36..38] != [0x04, 0x0c] {
		bail!("masks.key has an unexpected layout");
	}
	if primary.len() < 36 || primary[..4] != [0x30, 0x22, 0x04, 0x20] {
		bail!("primary.key has an unexpected layout");
	}
	let (mask, salt) = (&masks[4..36], &masks[38..50]);
	let kek = derive_kek(password, salt);
	let mut masked = Zeroizing::new([0u8; 32]);
	masked.copy_from_slice(&primary[4..36]);
	gost89_ecb_decrypt(&kek, &mut masked);

	let curve = ec::Curve::cryptopro_a();
	let m = BigUint::from_bytes_le(mask);
	let m_inv = m.modpow(&(&curve.q - 2u32), &curve.q);
	let d = BigUint::from_bytes_le(&masked[..]) * m_inv % &curve.q;
	if d == BigUint::ZERO {
		return Ok(None);
	}
	let (x, y) = curve.mul_g(&d).context("bad key")?;
	let (x, y) = (ec::to_le32(&x), ec::to_le32(&y));
	if x[..8] != header.fingerprint {
		return Ok(None);
	}
	let mut public = [0u8; 64];
	public[..32].copy_from_slice(&x);
	public[32..].copy_from_slice(&y);
	Ok(Some(PrivateKey { key: Zeroizing::new(ec::to_le32(&d)), paramset: header.paramset, public }))
}

impl PrivateKey {
	/// Unencrypted PKCS#8 PEM, as gost-engine reads it.
	pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
		// PrivateKeyInfo { 0, { id-tc26-gost3410-12-256, { paramset, id-tc26-gost3411-12-256 } },
		//                  OCTET STRING (32-byte key, little-endian) }
		let mut der = Zeroizing::new(Vec::with_capacity(72));
		der.extend_from_slice(&[0x30, 0x46, 0x02, 0x01, 0x00, 0x30, 0x1f, 0x06, 0x08]);
		der.extend_from_slice(OID_GOST2012_256_SIGN);
		der.extend_from_slice(&[0x30, 0x13, 0x06, 0x07]);
		der.extend_from_slice(self.paramset);
		der.extend_from_slice(&[0x06, 0x08, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x01, 0x02, 0x02, 0x04, 0x20]);
		der.extend_from_slice(&self.key[..]);
		crate::cert::pem("PRIVATE KEY", &der)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Real container in GOST_RDP_TEST_CONTAINER (header.key, masks.key, primary.key), its password
	/// in GOST_RDP_TEST_PASSWORD and the expected PEM key in GOST_RDP_TEST_KEY. Skipped if unset.
	#[test]
	fn real_container() {
		let Ok(dir) = std::env::var("GOST_RDP_TEST_CONTAINER") else {
			eprintln!("GOST_RDP_TEST_CONTAINER not set, skipping");
			return;
		};
		let rd = |f: &str| std::fs::read(format!("{dir}/{f}")).unwrap();
		let pw = std::env::var("GOST_RDP_TEST_PASSWORD").unwrap_or_default();
		let want = std::fs::read_to_string(std::env::var("GOST_RDP_TEST_KEY").unwrap()).unwrap();
		let header = Header::parse(&rd("header.key")).unwrap();
		let key = decrypt(&header, &rd("masks.key"), &rd("primary.key"), &pw).unwrap().expect("password");
		assert_eq!(*key.to_pkcs8_pem(), want);
		if let Ok(p2) = std::fs::read(format!("{dir}/primary2.key")) {
			let k2 = decrypt(&header, &rd("masks2.key"), &p2, &pw).unwrap().expect("password");
			assert_eq!(*k2.to_pkcs8_pem(), want);
		}
		let wrong = format!("{pw}x");
		assert!(decrypt(&header, &rd("masks.key"), &rd("primary.key"), &wrong).unwrap().is_none());
	}

	#[test]
	fn streebog_vectors() {
		// GOST R 34.11-2012, M1 and the empty message
		let m1 = b"012345678901234567890123456789012345678901234567890123456789012";
		assert_eq!(
			hex(&streebog(&[m1])),
			"9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500"
		);
		assert_eq!(hex(&streebog(&[])), "3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb");
	}

	#[test]
	fn gost89_byte_order() {
		// GOST R 34.12-2015 Magma test vector (big-endian), fed through the 28147-89 order
		let mut key: [u8; 32] = from_hex("ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
		key.chunks_mut(4).for_each(|w| w.reverse());
		let ct: [u8; 8] = from_hex("4ee901e5c2d8ca3d");
		let mut data = [0u8; 32];
		for i in 0..4 {
			let mut b = ct;
			b.reverse();
			data[i * 8..i * 8 + 8].copy_from_slice(&b);
		}
		gost89_ecb_decrypt(&key, &mut data);
		let mut pt: [u8; 8] = data[..8].try_into().unwrap();
		pt.reverse();
		assert_eq!(hex(&pt), "fedcba9876543210");
	}

	fn hex(b: &[u8]) -> String {
		b.iter().map(|x| format!("{x:02x}")).collect()
	}
	fn from_hex<const N: usize>(s: &str) -> [u8; N] {
		let v: Vec<u8> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
		v.try_into().unwrap()
	}
}
