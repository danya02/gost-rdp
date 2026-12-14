//! CryptoPro containers on a Rutoken S, read over PC/SC with plain ISO 7816 commands.
//!
//! Layout (file IDs as the card stores them, byte-swapped compared to what OpenSC prints):
//! MF / 0000 / 0000 / 0200 / 00NN is container NN (NN = 0A, 0B, ...), with files 0jNN:
//! 01 masks, 02 primary, 03 header, 04 masks2, 05 primary2, 06 name.
//! Name and header are readable by anyone; masks and primary need the user PIN (CHV2).

use anyhow::{anyhow, bail, Context as _, Result};
use pcsc::{Card, Context, Disposition, Protocols, Scope, ShareMode};
use std::ffi::{CStr, CString};
use zeroize::Zeroizing;

use crate::container::{self, Header, PrivateKey};

const CONTAINERS_DIR: [[u8; 2]; 3] = [[0x00, 0x00], [0x00, 0x00], [0x02, 0x00]];
const USER_PIN: u8 = 0x02;
pub const PIN_BLOCKED: &str = "the token's PIN is blocked; it can be unblocked with the admin PIN";

/// A container found on a token.
#[derive(Clone)]
pub struct TokenContainer {
	pub reader: CString,
	/// NN in the container's directory ID.
	pub id: u8,
	pub name: String,
	pub header: Header,
}

impl TokenContainer {
	pub fn reader_name(&self) -> String {
		self.reader.to_string_lossy().into_owned()
	}
}

struct Fcp {
	fid: [u8; 2],
	size: usize,
	is_dir: bool,
}

fn parse_fcp(r: &[u8]) -> Option<Fcp> {
	// 62 len { 80 02 size(LE) | 82 02 type | 83 02 fid | ... }
	let body = r.get(2..)?;
	let (mut i, mut fcp) = (0, Fcp { fid: [0; 2], size: 0, is_dir: false });
	while i + 2 <= body.len() {
		let (t, l) = (body[i], body[i + 1] as usize);
		let v = body.get(i + 2..i + 2 + l)?;
		match (t, l) {
			(0x80, 2) => fcp.size = u16::from_le_bytes([v[0], v[1]]) as usize,
			(0x82, 2) => fcp.is_dir = v[0] == 0x38,
			(0x83, 2) => fcp.fid = [v[0], v[1]],
			_ => {}
		}
		i += 2 + l;
	}
	Some(fcp)
}

struct Token {
	card: Card,
}

impl Token {
	fn apdu(&self, cmd: &[u8]) -> Result<(Vec<u8>, u16)> {
		let mut buf = [0u8; 300];
		let r = self.card.transmit(cmd, &mut buf).context("token communication failed")?;
		if r.len() < 2 {
			return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "short response from the token").into());
		}
		let sw = u16::from_be_bytes([r[r.len() - 2], r[r.len() - 1]]);
		Ok((r[..r.len() - 2].to_vec(), sw))
	}

	/// SELECT by path from the MF; returns None if a file on the way doesn't exist.
	fn select_path(&self, path: &[[u8; 2]]) -> Result<Option<Fcp>> {
		let mut cmd = vec![0x00, 0xa4, 0x08, 0x00, (path.len() * 2) as u8];
		path.iter().for_each(|f| cmd.extend_from_slice(f));
		self.select(&cmd)
	}

	fn select(&self, cmd: &[u8]) -> Result<Option<Fcp>> {
		match self.apdu(cmd)? {
			(r, 0x9000) => Ok(Some(parse_fcp(&r).context("bad file information from the token")?)),
			(_, 0x6a82) => Ok(None),
			(_, sw) => bail!("token refused SELECT ({sw:04X})"),
		}
	}

	/// IDs of the subdirectories of the current directory.
	fn list_dirs(&self) -> Result<Vec<[u8; 2]>> {
		let mut out = Vec::new();
		let mut cur = self.select(&[0x00, 0xa4, 0x00, 0x00, 0x00])?;
		while let Some(f) = cur {
			// selecting a subdirectory enters it; selecting a file stays in the current one
			if f.is_dir {
				out.push(f.fid);
				self.select(&[0x00, 0xa4, 0x03, 0x00, 0x00])?;
			}
			cur = self.select(&[0x00, 0xa4, 0x00, 0x02, 0x02, f.fid[0], f.fid[1]])?;
		}
		Ok(out)
	}

	fn read(&self, size: usize) -> Result<Zeroizing<Vec<u8>>> {
		let mut out = Zeroizing::new(Vec::with_capacity(size));
		while out.len() < size {
			let n = (size - out.len()).min(256);
			let off = out.len() as u16;
			let (d, sw) = self.apdu(&[0x00, 0xb0, (off >> 8) as u8, off as u8, n as u8])?;
			match sw {
				0x9000 if !d.is_empty() => out.extend_from_slice(&d),
				0x6982 => bail!("the token needs the PIN to read this file"),
				_ => bail!("token refused READ BINARY ({sw:04X})"),
			}
		}
		Ok(out)
	}

	fn read_file(&self, id: u8, file: u8) -> Result<Zeroizing<Vec<u8>>> {
		let mut path = CONTAINERS_DIR.to_vec();
		path.extend([[0x00, id], [file, id]]);
		let f = self.select_path(&path)?.ok_or_else(|| anyhow!("file {file:02X}{id:02X} missing"))?;
		self.read(f.size)
	}

	/// PIN attempts left, None if the token doesn't say.
	fn pin_tries(&self) -> Result<Option<u8>> {
		Ok(match self.apdu(&[0x00, 0x20, 0x00, USER_PIN])?.1 {
			sw if sw & 0xfff0 == 0x63c0 => Some((sw & 0xf) as u8),
			0x6983 => Some(0),
			_ => None,
		})
	}
}

fn is_rutoken_s(atr: &[u8]) -> bool {
	atr.windows(7).any(|w| w == b"ruTokns")
}

fn connect(ctx: &Context, reader: &CStr) -> Result<Option<Token>> {
	let card = match ctx.connect(reader, ShareMode::Shared, Protocols::ANY) {
		Ok(c) => c,
		Err(pcsc::Error::NoSmartcard | pcsc::Error::RemovedCard) => return Ok(None),
		Err(e) => return Err(e).context("cannot connect to the token"),
	};
	let mut names = [0u8; 256];
	let mut atr = [0u8; 64];
	let st = card.status2(&mut names, &mut atr).context("token status")?;
	if !is_rutoken_s(st.atr()) {
		return Ok(None);
	}
	Ok(Some(Token { card }))
}

/// PC/SC context, or None if pcscd isn't there (then there are no tokens either).
fn context() -> Option<Context> {
	Context::establish(Scope::User).ok()
}

/// Why no token was found, for error messages.
pub fn hint() -> &'static str {
	let Some(ctx) = context() else {
		return "pcscd is not running; enable it with: sudo systemctl enable --now pcscd.socket";
	};
	match ctx.list_readers_len() {
		Ok(n) if n > 2 => "no certificate in a CryptoPro container on the plugged-in token",
		_ => "no token plugged in, or its driver is missing (a Rutoken S needs ifd-rutokens; replug it after installing)",
	}
}

/// All containers with a certificate on all plugged-in Rutoken S. No PIN needed.
pub fn scan() -> Result<Vec<TokenContainer>> {
	let Some(ctx) = context() else { return Ok(Vec::new()) };
	let readers = match ctx.list_readers_owned() {
		Ok(r) => r,
		Err(pcsc::Error::NoReadersAvailable) => return Ok(Vec::new()),
		Err(e) => return Err(e).context("cannot list smart card readers"),
	};
	let mut out = Vec::new();
	for reader in readers {
		let Some(tok) = connect(&ctx, &reader)? else { continue };
		if tok.select_path(&CONTAINERS_DIR)?.is_none() {
			continue;
		}
		for fid in tok.list_dirs()? {
			let id = fid[1];
			let Ok(raw) = tok.read_file(id, 0x03) else { continue };
			let Ok(header) = Header::parse(&raw) else { continue };
			if header.cert.is_none() {
				continue;
			}
			let name = tok
				.read_file(id, 0x06)
				.ok()
				.and_then(|n| {
					// 30 len 16 len name
					let l = *n.get(3)? as usize;
					Some(String::from_utf8_lossy(n.get(4..4 + l)?).into_owned())
				})
				.unwrap_or_default();
			out.push(TokenContainer { reader: reader.clone(), id, name, header });
		}
	}
	Ok(out)
}

pub enum PinResult {
	Key(PrivateKey),
	WrongPin { tries_left: Option<u8> },
}

pub enum PinError {
	Retry(anyhow::Error),
	Fatal(anyhow::Error),
}

fn card_error(e: anyhow::Error) -> PinError {
	use pcsc::Error::*;
	match e.downcast_ref::<pcsc::Error>() {
		Some(NoSmartcard | RemovedCard | UnknownReader | ReaderUnavailable | NoReadersAvailable) => {
			PinError::Fatal(e.context("the token was removed"))
		}
		Some(ChvBlocked) => PinError::Fatal(e.context(PIN_BLOCKED)),
		Some(CancelledByUser) => PinError::Fatal(anyhow!("cancelled")),
		Some(SharingViolation) => PinError::Retry(e.context("another program is using the token")),
		_ => PinError::Retry(e),
	}
}

fn pin_token(c: &TokenContainer) -> Result<Token, PinError> {
	let ctx = context().context("pcscd is not running").map_err(PinError::Retry)?;
	connect(&ctx, &c.reader).map_err(card_error)?.context("the token was removed").map_err(PinError::Fatal)
}

/// None means that VERIFY succeeded and the key can be read.
fn verify_result(sw: u16) -> Result<Option<PinResult>, PinError> {
	match sw {
		0x9000 => Ok(None),
		0x6300 => Ok(Some(PinResult::WrongPin { tries_left: None })),
		0x63c0 | 0x6983 => Err(PinError::Fatal(anyhow!(PIN_BLOCKED))),
		0x63c1..=0x63cf => Ok(Some(PinResult::WrongPin { tries_left: Some((sw & 0xf) as u8) })),
		0x6700 | 0x6a80 => Err(PinError::Retry(anyhow!("The PIN has the wrong length."))),
		_ => Err(PinError::Retry(anyhow!("token refused the PIN ({sw:04X})"))),
	}
}

/// Reads the key of `c` after verifying the PIN.
/// `ask_password` is used only if the container also has a password of its own.
pub fn read_key(
	c: &TokenContainer,
	pin: &str,
	ask_password: &mut dyn FnMut() -> Result<Option<Zeroizing<String>>>,
) -> Result<PinResult, PinError> {
	let mut tok = pin_token(c)?;
	// Exclusive while the PIN is verified; the card is reset afterwards so the verified state
	// doesn't outlive this call.
	tok.card.reconnect(ShareMode::Exclusive, Protocols::ANY, Disposition::LeaveCard)
		.context("cannot get exclusive access to the token").map_err(card_error)?;
	let tx = TokenSession { tok };
	let sw = {
		let mut cmd = Zeroizing::new(vec![0x00, 0x20, 0x00, USER_PIN, pin.len() as u8]);
		cmd.extend_from_slice(pin.as_bytes());
		tx.tok.apdu(&cmd).map_err(card_error)?.1
	};
	if let Some(result) = verify_result(sw)? {
		return Ok(result);
	}
	let communication_error = |e: &anyhow::Error| e.is::<pcsc::Error>() || e.is::<std::io::Error>();
	let read_required = |file| tx.tok.read_file(c.id, file).map_err(|e| {
		if communication_error(&e) { card_error(e) } else { PinError::Fatal(e) }
	});
	let read_copy = |file| match tx.tok.read_file(c.id, file) {
		Ok(data) => Ok(Some(data)),
		Err(e) if communication_error(&e) => Err(card_error(e)),
		Err(_) => Ok(None),
	};
	let masks = read_required(0x01)?;
	let primary = read_required(0x02)?;
	let copies = (read_copy(0x04)?, read_copy(0x05)?);
	drop(tx); // resets the card
	let mut password = Zeroizing::new(String::new());
	loop {
		if let Some(k) = container::decrypt(&c.header, &masks, &primary, &password).map_err(PinError::Fatal)? {
			return Ok(PinResult::Key(k));
		}
		if let (Some(m2), Some(p2)) = &copies {
			if let Some(k) = container::decrypt(&c.header, m2, p2, &password).map_err(PinError::Fatal)? {
				return Ok(PinResult::Key(k));
			}
		}
		// Containers made at a signing desk have no password of their own (the PIN protects them).
		match ask_password().map_err(PinError::Fatal)? {
			Some(p) => password = p,
			None => return Err(PinError::Fatal(anyhow!("cancelled"))),
		}
	}
}

/// PIN attempts left on the token holding `c`.
pub fn pin_tries(c: &TokenContainer) -> Result<Option<u8>, PinError> {
	pin_token(c)?.pin_tries().map_err(card_error)
}

struct TokenSession {
	tok: Token,
}

impl Drop for TokenSession {
	fn drop(&mut self) {
		let _ = self.tok.card.reconnect(ShareMode::Shared, Protocols::ANY, Disposition::ResetCard);
	}
}

#[cfg(test)]
mod tests {
	use super::{verify_result, PinError, PinResult, PIN_BLOCKED};

	#[test]
	fn verify_status() {
		assert!(matches!(verify_result(0x9000), Ok(None)));
		assert!(matches!(verify_result(0x6300), Ok(Some(PinResult::WrongPin { tries_left: None }))));
		assert!(matches!(verify_result(0x63c2), Ok(Some(PinResult::WrongPin { tries_left: Some(2) }))));
		for sw in [0x63c0, 0x6983] {
			assert!(matches!(verify_result(sw), Err(PinError::Fatal(e)) if e.to_string() == PIN_BLOCKED));
		}
		for sw in [0x6700, 0x6a80] {
			assert!(matches!(verify_result(sw), Err(PinError::Retry(e)) if e.to_string() == "The PIN has the wrong length."));
		}
		assert!(matches!(verify_result(0x6f00), Err(PinError::Retry(e)) if e.to_string() == "token refused the PIN (6F00)"));
	}
}
