//! Just enough elliptic-curve arithmetic to recompute a public key from a private key, so a
//! decrypted container can be checked against the fingerprint in its header. Jacobian
//! coordinates, double-and-add; not constant time (it runs once, locally, on the user's own key).

use num_bigint::BigUint;

pub struct Curve {
	pub p: BigUint,
	pub a: BigUint,
	pub q: BigUint,
	g: (BigUint, BigUint),
}

type Jac = Option<(BigUint, BigUint, BigUint)>; // None = point at infinity

fn hex(s: &str) -> BigUint {
	BigUint::parse_bytes(s.as_bytes(), 16).unwrap()
}

/// Little-endian, padded to 32 bytes.
pub fn to_le32(n: &BigUint) -> [u8; 32] {
	let mut out = [0u8; 32];
	let b = n.to_bytes_le();
	out[..b.len()].copy_from_slice(&b);
	out
}

impl Curve {
	/// id-GostR3410-2001-CryptoPro-A-ParamSet; XchA uses the same curve.
	pub fn cryptopro_a() -> Curve {
		Curve {
			p: hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97"),
			a: hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD94"),
			q: hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6C611070995AD10045841B09B761B893"),
			g: (
				BigUint::from(1u32),
				hex("8D91E471E0989CDA27DF505A453F2B7635294F2DDF23E3B122ACC99C9E9F1E14"),
			),
		}
	}

	fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
		(a + &self.p - b % &self.p) % &self.p
	}
	fn mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
		a * b % &self.p
	}

	fn double(&self, pt: &Jac) -> Jac {
		let (x, y, z) = pt.as_ref()?;
		if *y == BigUint::ZERO {
			return None;
		}
		let y2 = self.mul(y, y);
		let s = self.mul(&(x * 4u32), &y2);
		let z2 = self.mul(z, z);
		let m = (self.mul(&(x * 3u32), x) + self.mul(&self.a, &self.mul(&z2, &z2))) % &self.p;
		let x3 = self.sub(&self.mul(&m, &m), &(&s * 2u32));
		let y3 = self.sub(&self.mul(&m, &self.sub(&s, &x3)), &(self.mul(&y2, &y2) * 8u32));
		let z3 = self.mul(&(y * 2u32), z);
		Some((x3, y3, z3))
	}

	fn add(&self, p1: &Jac, p2: &Jac) -> Jac {
		let Some((x1, y1, z1)) = p1 else { return p2.clone() };
		let Some((x2, y2, z2)) = p2 else { return p1.clone() };
		let (z1s, z2s) = (self.mul(z1, z1), self.mul(z2, z2));
		let u1 = self.mul(x1, &z2s);
		let u2 = self.mul(x2, &z1s);
		let s1 = self.mul(y1, &self.mul(&z2s, z2));
		let s2 = self.mul(y2, &self.mul(&z1s, z1));
		if u1 == u2 {
			return if s1 == s2 { self.double(p1) } else { None };
		}
		let h = self.sub(&u2, &u1);
		let r = self.sub(&s2, &s1);
		let h2 = self.mul(&h, &h);
		let h3 = self.mul(&h2, &h);
		let u1h2 = self.mul(&u1, &h2);
		let x3 = self.sub(&self.sub(&self.mul(&r, &r), &h3), &(&u1h2 * 2u32));
		let y3 = self.sub(&self.mul(&r, &self.sub(&u1h2, &x3)), &self.mul(&s1, &h3));
		let z3 = self.mul(&h, &self.mul(z1, z2));
		Some((x3, y3, z3))
	}

	/// k·G in affine coordinates, or None for the point at infinity.
	pub fn mul_g(&self, k: &BigUint) -> Option<(BigUint, BigUint)> {
		let g: Jac = Some((self.g.0.clone(), self.g.1.clone(), BigUint::from(1u32)));
		let mut acc: Jac = None;
		for i in (0..k.bits()).rev() {
			acc = self.double(&acc);
			if k.bit(i) {
				acc = self.add(&acc, &g);
			}
		}
		let (x, y, z) = acc?;
		let zi = z.modpow(&(&self.p - 2u32), &self.p);
		let zi2 = self.mul(&zi, &zi);
		Some((self.mul(&x, &zi2), self.mul(&y, &self.mul(&zi2, &zi))))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn generator_order() {
		let c = Curve::cryptopro_a();
		assert!(c.mul_g(&c.q).is_none());
		assert_eq!(c.mul_g(&BigUint::from(1u32)).unwrap(), c.g);
		// 2G computed by doubling equals G + G through the generic path
		let two = c.mul_g(&BigUint::from(2u32)).unwrap();
		let three = c.mul_g(&BigUint::from(3u32)).unwrap();
		let g = Some((c.g.0.clone(), c.g.1.clone(), BigUint::from(1u32)));
		let t = c.add(&Some((two.0.clone(), two.1.clone(), BigUint::from(1u32))), &g).unwrap();
		let zi = t.2.modpow(&(&c.p - 2u32), &c.p);
		let zi2 = c.mul(&zi, &zi);
		assert_eq!((c.mul(&t.0, &zi2), c.mul(&t.1, &c.mul(&zi2, &zi))), three);
	}
}
