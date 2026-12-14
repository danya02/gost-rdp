//! Terminal prompts with inquire, and pinentry for desktop prompts and errors.

use anyhow::{anyhow, bail, Context, Result};
use inquire::{error::InquireError, Confirm, Password, PasswordDisplayMode, Select, Text};
use std::io::{BufRead, BufReader, IsTerminal, Write};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use zeroize::{Zeroize, Zeroizing};

pub fn interactive() -> bool {
	std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// Whether `secret` has a way to ask: a terminal, or pinentry.
pub fn can_ask_secret() -> bool {
	interactive()
		|| std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("pinentry").is_file()))
}

fn cancelled(e: InquireError) -> anyhow::Error {
	match e {
		InquireError::OperationCanceled | InquireError::OperationInterrupted => anyhow!("cancelled"),
		e => anyhow!(e),
	}
}

pub fn text(msg: &str, default: &str, help: Option<&str>) -> Result<String> {
	let mut t = Text::new(msg);
	if !default.is_empty() {
		t = t.with_default(default);
	}
	if let Some(h) = help {
		t = t.with_help_message(h);
	}
	Ok(t.prompt().map_err(cancelled)?.trim().to_string())
}

pub fn required(msg: &str, default: &str, help: Option<&str>) -> Result<String> {
	loop {
		let v = text(msg, default, help)?;
		if !v.is_empty() {
			return Ok(v);
		}
		eprintln!("This one is required.");
	}
}

pub fn confirm(msg: &str, default: bool) -> Result<bool> {
	Confirm::new(msg).with_default(default).prompt().map_err(cancelled)
}

pub fn confirm_help(msg: &str, default: bool, help: &str) -> Result<bool> {
	Confirm::new(msg).with_default(default).with_help_message(help).prompt().map_err(cancelled)
}

pub fn select<T: std::fmt::Display>(msg: &str, options: Vec<T>) -> Result<T> {
	Select::new(msg, options).prompt().map_err(cancelled)
}

/// `select` with the cursor starting on options[start].
pub fn select_from<T: std::fmt::Display>(msg: &str, options: Vec<T>, start: usize, help: &str) -> Result<T> {
	Select::new(msg, options).with_starting_cursor(start).with_help_message(help).prompt().map_err(cancelled)
}

/// Asks for a new secret twice (for storing it).
pub fn new_password(msg: &str) -> Result<Zeroizing<String>> {
	Password::new(msg)
		.with_display_mode(PasswordDisplayMode::Masked)
		.with_custom_confirmation_message("Again:")
		.prompt()
		.map(Zeroizing::new)
		.map_err(cancelled)
}

/// Asks for a PIN or password. `error` is shown above the prompt (e.g. "Wrong PIN").
/// None if the user cancelled.
pub fn secret(title: &str, desc: &str, label: &str, error: Option<&str>) -> Result<Option<Zeroizing<String>>> {
	if interactive() {
		if let Some(e) = error {
			eprintln!("{e}");
		}
		eprintln!("{desc}");
		return match Password::new(label).with_display_mode(PasswordDisplayMode::Masked).without_confirmation().prompt() {
			Ok(p) => Ok(Some(Zeroizing::new(p))),
			Err(InquireError::OperationCanceled | InquireError::OperationInterrupted) => Ok(None),
			Err(e) => Err(anyhow!(e)),
		};
	}
	with_pinentry(title, desc, |pinentry| {
		pinentry.command(&format!("SETPROMPT {}", esc(label)))?;
		if let Some(e) = error {
			pinentry.command(&format!("SETERROR {}", esc(e)))?;
		}
		pinentry.get_pin()
	})
}

/// Shows a fatal error from a desktop launcher.
pub fn show_error(error: &str) {
	let result = with_pinentry("gost-rdp", error, |pinentry| {
		pinentry.command("SETOK OK")?;
		pinentry.command("CONFIRM --one-button")
	});
	if matches!(result, Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)) {
		let _ = Command::new("notify-send")
			.args(["--", "gost-rdp", error])
			.stdin(Stdio::null())
			.stdout(Stdio::null())
			.stderr(Stdio::null())
			.status();
	}
}

/// Asks before using one of the last PIN attempts.
pub fn confirm_pin_attempt(msg: &str) -> Result<bool> {
	if interactive() {
		return confirm(msg, false);
	}
	with_pinentry("gost-rdp", msg, |pinentry| {
		pinentry.command("SETOK Continue")?;
		writeln!(pinentry.input, "CONFIRM")?;
		if pinentry.read_status()? {
			return Ok(true);
		}
		let code = pinentry.line.split_ascii_whitespace().nth(1).and_then(|code| code.parse::<u32>().ok());
		// Assuan carries the GPG error source in the high bits of the code.
		match code.map(|code| code & 0xffff) {
			Some(99 | 114) => Ok(false), // canceled or not confirmed
			_ => bail!("pinentry: {}", pinentry.line.trim_end()),
		}
	})
}

/// Percent-escaping for Assuan command arguments.
fn esc(s: &str) -> String {
	let mut o = String::with_capacity(s.len());
	for c in s.chars() {
		match c {
			'%' => o.push_str("%25"),
			'\n' => o.push_str("%0A"),
			'\r' => o.push_str("%0D"),
			c => o.push(c),
		}
	}
	o
}

fn unesc(s: &str) -> Zeroizing<String> {
	let b = s.as_bytes();
	let mut out = Zeroizing::new(Vec::with_capacity(b.len()));
	let mut i = 0;
	while i < b.len() {
		if b[i] == b'%' && i + 2 < b.len() {
			if let Some(v) = s.get(i + 1..i + 3).and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
				out.push(v);
				i += 3;
				continue;
			}
		}
		out.push(b[i]);
		i += 1;
	}
	Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

struct Pinentry {
	input: ChildStdin,
	output: BufReader<ChildStdout>,
	line: Zeroizing<String>,
}

impl Pinentry {
	fn read_line(&mut self) -> Result<bool> {
		self.line.zeroize();
		Ok(self.output.read_line(&mut self.line)? != 0)
	}

	fn read_status(&mut self) -> Result<bool> {
		while self.read_line()? {
			if self.line.starts_with("OK") {
				return Ok(true);
			}
			if self.line.starts_with("ERR") {
				return Ok(false);
			}
		}
		bail!("pinentry closed the connection");
	}

	fn expect_ok(&mut self) -> Result<()> {
		if !self.read_status()? {
			bail!("pinentry: {}", self.line.trim_end());
		}
		Ok(())
	}

	fn command(&mut self, cmd: &str) -> Result<()> {
		writeln!(self.input, "{cmd}")?;
		self.expect_ok()
	}

	fn get_pin(&mut self) -> Result<Option<Zeroizing<String>>> {
		writeln!(self.input, "GETPIN")?;
		let mut pin = None;
		while self.read_line()? {
			if let Some(d) = self.line.strip_prefix("D ") {
				pin = Some(unesc(d.trim_end_matches(['\n', '\r'])));
			} else if self.line.starts_with("OK") {
				return Ok(Some(pin.unwrap_or_default()));
			} else if self.line.starts_with("ERR") {
				break;
			}
		}
		Ok(None)
	}
}

/// Opens a pinentry Assuan connection and sets the dialog's title and description.
fn with_pinentry<T>(title: &str, desc: &str, f: impl FnOnce(&mut Pinentry) -> Result<T>) -> Result<T> {
	let mut child = Command::new("pinentry")
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::null())
		.spawn()
		.context("no terminal to ask in, and pinentry is not installed")?;
	let mut pinentry = Pinentry {
		input: child.stdin.take().unwrap(),
		output: BufReader::new(child.stdout.take().unwrap()),
		line: Zeroizing::new(String::new()),
	};
	let result = (|| {
		pinentry.expect_ok()?;
		pinentry.command(&format!("SETTITLE {}", esc(title)))?;
		pinentry.command(&format!("SETDESC {}", esc(desc)))?;
		f(&mut pinentry)
	})();
	let _ = writeln!(pinentry.input, "BYE");
	drop(pinentry);
	let _ = child.wait();
	result
}

#[cfg(test)]
mod tests {
	use super::{esc, unesc};

	#[test]
	fn assuan_escaping() {
		let plain = "é %0A\r\nCONFIRM --one-button";
		let escaped = "é %250A%0D%0ACONFIRM --one-button";
		assert_eq!(esc(plain), escaped);
		assert_eq!(&*unesc(escaped), plain);
		assert_eq!(&*unesc("%aé%GG%"), "%aé%GG%");
	}
}
