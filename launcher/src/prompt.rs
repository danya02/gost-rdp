//! Asking the user things: inquire in a terminal, pinentry for secrets without one (desktop
//! launchers have no terminal).

use anyhow::{anyhow, bail, Context, Result};
use inquire::{error::InquireError, Confirm, Password, PasswordDisplayMode, Select, Text};
use std::io::{BufRead, BufReader, IsTerminal, Write};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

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
	pinentry(title, desc, label, error)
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
			if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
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

/// Minimal Assuan client for pinentry (GnuPG's PIN dialog: GUI or curses, whichever is available).
fn pinentry(title: &str, desc: &str, label: &str, error: Option<&str>) -> Result<Option<Zeroizing<String>>> {
	let mut child = Command::new("pinentry")
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::null())
		.spawn()
		.context("no terminal to ask in, and pinentry is not installed")?;
	let mut w = child.stdin.take().unwrap();
	let mut r = BufReader::new(child.stdout.take().unwrap());
	let mut line = Zeroizing::new(String::new());
	let expect_ok = |r: &mut BufReader<_>, line: &mut String| -> Result<()> {
		line.clear();
		r.read_line(line)?;
		if !line.starts_with("OK") {
			bail!("pinentry: {}", line.trim());
		}
		Ok(())
	};
	expect_ok(&mut r, &mut line)?;
	let mut cmds = vec![format!("SETTITLE {}", esc(title)), format!("SETDESC {}", esc(desc)), format!("SETPROMPT {}", esc(label))];
	if let Some(e) = error {
		cmds.push(format!("SETERROR {}", esc(e)));
	}
	for c in cmds {
		writeln!(w, "{c}")?;
		expect_ok(&mut r, &mut line)?;
	}
	writeln!(w, "GETPIN")?;
	let mut pin = None;
	loop {
		line.clear();
		if r.read_line(&mut line)? == 0 {
			break;
		}
		if let Some(d) = line.strip_prefix("D ") {
			pin = Some(unesc(d.trim_end_matches(['\n', '\r'])));
		} else if line.starts_with("OK") {
			pin.get_or_insert_with(|| Zeroizing::new(String::new()));
			break;
		} else if line.starts_with("ERR") {
			pin = None; // cancelled
			break;
		}
	}
	let _ = writeln!(w, "BYE");
	drop(w);
	let _ = child.wait();
	Ok(pin)
}
