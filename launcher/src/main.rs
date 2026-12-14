//! gost-rdp: connect to a work PC through a GOST TLS RD Gateway with a GOST client certificate,
//! from PEM files or straight off a Rutoken S.

mod cert;
mod container;
mod ec;
mod launch;
mod profile;
mod prompt;
mod setup;
mod token;

use anyhow::{bail, Context, Result};

use cert::CertInfo;
use container::PrivateKey;
use launch::Credentials;
use profile::{CertSource, Config, Profile};
use token::{PinError, PinResult, TokenContainer};

const USAGE: &str = "\
Usage: gost-rdp [--profile NAME] [xfreerdp options...]
       gost-rdp setup [--profile NAME] [options]   create or change a profile
       gost-rdp profiles                           list profiles
       gost-rdp tokens                             list certificates on plugged-in Rutoken S
       gost-rdp --version

Without --profile, the profile of the certificate on the plugged-in token is used, or the only
profile there is. With no profile yet, setup runs first.

Setup options (each skips its question):
  --gateway HOST    RD gateway host name
  --ca FILE         CA certificate of the gateway, PEM or DER (repeatable)
  --ca-sha256 HEX   expected SHA-256 fingerprint of the CA (with exactly one --ca)
  --pfx FILE        client certificate and key exported from Windows
  --cert FILE --key FILE   client certificate and key as PEM files
  --host NAME       work PC, as in mstsc
  --user NAME       Windows login, without the domain
  --domain NAME     domain
  --windows-keys yes|no   send Windows-key shortcuts (Win+1…9, …) to the PC
  --ask-password gost-rdp|freerdp   who asks for the Windows password if the keyring
                    doesn't have it: gost-rdp (terminal, or pinentry without one) or the
                    FreeRDP client (xfreerdp: terminal; sdl-freerdp: its own login window)
Run setup again to change a profile; it starts from the current answers.
Profiles are in $XDG_CONFIG_HOME/gost-rdp/profiles/.";

fn main() {
	let code = match run() {
		Ok(code) => code,
		Err(e) => {
			let message = format!("{e:#}");
			eprintln!("gost-rdp: {message}");
			if !prompt::interactive() && message != "cancelled" {
				prompt::show_error(&message);
			}
			1
		}
	};
	std::process::exit(code);
}

fn run() -> Result<i32> {
	let args: Vec<String> = std::env::args().skip(1).collect();
	let cfg = Config::new()?;
	match args.first().map(String::as_str) {
		Some("-V" | "--version") => {
			println!("gost-rdp {}", env!("CARGO_PKG_VERSION"));
			Ok(0)
		}
		Some("-h" | "--help" | "help") => {
			println!("{USAGE}");
			Ok(0)
		}
		Some("setup") => {
			migrate(&cfg)?;
			let name = setup::run(&cfg, parse_setup(&args[1..])?)?;
			let hint = if cfg.load_all()?.len() > 1 { format!(" --profile {name}") } else { String::new() };
			eprintln!("Connect with: gost-rdp{hint}");
			Ok(0)
		}
		Some("profiles") => list_profiles(&cfg).map(|()| 0),
		Some("tokens") => list_tokens().map(|()| 0),
		_ => connect(&cfg, args),
	}
}

fn value(args: &[String], i: &mut usize) -> Result<String> {
	*i += 1;
	args.get(*i).cloned().with_context(|| format!("{} needs a value", args[*i - 1]))
}

fn parse_setup(args: &[String]) -> Result<setup::Opts> {
	let mut o = setup::Opts::default();
	let mut i = 0;
	while i < args.len() {
		let a = args[i].as_str();
		match a {
			"--profile" => o.profile = Some(value(args, &mut i)?),
			"--gateway" => o.gateway = Some(value(args, &mut i)?),
			"--ca" => o.cas.push(value(args, &mut i)?.into()),
			"--ca-sha256" => o.ca_sha256 = Some(value(args, &mut i)?),
			"--pfx" => o.pfx = Some(value(args, &mut i)?.into()),
			"--cert" => o.cert = Some(value(args, &mut i)?.into()),
			"--key" => o.key = Some(value(args, &mut i)?.into()),
			"--host" => o.host = Some(value(args, &mut i)?),
			"--user" => o.user = Some(value(args, &mut i)?),
			"--domain" => o.domain = Some(value(args, &mut i)?),
			"--windows-keys" => {
				o.windows_keys = Some(match value(args, &mut i)?.as_str() {
					"yes" => true,
					"no" => false,
					_ => bail!("--windows-keys takes yes or no"),
				})
			}
			"--ask-password" => {
				o.ask_password = Some(match value(args, &mut i)?.as_str() {
					"gost-rdp" => profile::AskPassword::GostRdp,
					"freerdp" => profile::AskPassword::Freerdp,
					_ => bail!("--ask-password takes gost-rdp or freerdp"),
				})
			}
			"-h" | "--help" => {
				println!("{USAGE}");
				std::process::exit(0);
			}
			_ => bail!("unknown option {a}\n{USAGE}"),
		}
		i += 1;
	}
	if o.cert.is_some() != o.key.is_some() {
		bail!("--cert and --key go together");
	}
	Ok(o)
}

fn migrate(cfg: &Config) -> Result<()> {
	if let Some(name) = cfg.migrate_old()? {
		eprintln!("Moved the settings from {} into profile {name}.", cfg.dir.join("config").display());
	}
	Ok(())
}

/// Token containers with their certificates, valid ones first.
fn token_certs() -> Vec<(TokenContainer, CertInfo)> {
	let found = token::scan().unwrap_or_else(|e| {
		eprintln!("gost-rdp: could not look for tokens: {e:#}");
		Vec::new()
	});
	let mut v: Vec<_> = found
		.into_iter()
		.filter_map(|c| {
			let i = CertInfo::parse(c.header.cert.as_ref()?).ok()?;
			Some((c, i))
		})
		.collect();
	v.sort_by_key(|(_, i)| std::cmp::Reverse((i.valid_now() && i.logon, i.not_after)));
	v
}

fn connect(cfg: &Config, mut args: Vec<String>) -> Result<i32> {
	// our options come first; everything after them (or after --) goes to xfreerdp
	let mut chosen = std::env::var("GOST_RDP_PROFILE").ok().filter(|s| !s.is_empty());
	loop {
		match args.first().map(String::as_str) {
			Some("--profile") if args.len() >= 2 => {
				chosen = Some(args[1].clone());
				args.drain(..2);
			}
			Some(a) if a.starts_with("--profile=") => {
				chosen = Some(a["--profile=".len()..].to_string());
				args.remove(0);
			}
			Some("--") => {
				args.remove(0);
				break;
			}
			Some("--profile") => bail!("--profile needs a name"),
			_ => break,
		}
	}
	migrate(cfg)?;
	let profiles = cfg.load_all()?;
	let tokens = token_certs();

	let (name, profile) = match chosen {
		Some(n) => match cfg.load(&n)? {
			Some(p) => (n, p),
			None => {
				if !prompt::interactive() {
					bail!("no profile {n}; run gost-rdp setup --profile {n} in a terminal");
				}
				eprintln!("There is no profile {n} yet, let's set it up.");
				let opts = setup::Opts { profile: Some(n), ..Default::default() };
				let n = setup::run(cfg, opts)?;
				let p = cfg.load(&n)?.context("profile vanished")?;
				(n, p)
			}
		},
		None => pick(cfg, &profiles, &tokens)?,
	};
	eprintln!("gost-rdp: profile {name}: {} at {} via {}", profile.account(), profile.host, profile.gateway);

	let creds = match &profile.cert {
		CertSource::Files { cert, key } => Credentials::Files { cert: cert.clone(), key: key.clone() },
		CertSource::Token { sha256, subject } => {
			let Some((c, info)) = tokens.iter().find(|(_, i)| i.sha256() == *sha256) else {
				bail!("plug in the Rutoken S with the certificate of {subject} ({})", token::hint());
			};
			let key = unlock(c, info)?;
			Credentials::Memory { cert_pem: info.pem(), key_pem: key.to_pkcs8_pem() }
		}
	};
	launch::run(cfg, &profile, creds, &args)
}

/// Which profile to use when none is named.
fn pick(cfg: &Config, profiles: &[(String, Profile)], tokens: &[(TokenContainer, CertInfo)]) -> Result<(String, Profile)> {
	let interactive = prompt::interactive();
	let token_hashes: Vec<String> = tokens.iter().map(|(_, i)| i.sha256()).collect();
	let on_token = |p: &Profile| matches!(&p.cert, CertSource::Token { sha256, .. } if token_hashes.contains(sha256));

	// 1. the profile(s) of the plugged-in token
	let matching: Vec<_> = profiles.iter().filter(|(_, p)| on_token(p)).cloned().collect();
	if matching.len() == 1 {
		return Ok(matching.into_iter().next().unwrap());
	}
	if matching.len() > 1 {
		return choose(matching, interactive);
	}
	// 2. a usable certificate on the token that no profile knows yet
	let known: Vec<String> = profiles
		.iter()
		.filter_map(|(_, p)| match &p.cert {
			CertSource::Token { sha256, .. } => Some(sha256.clone()),
			_ => None,
		})
		.collect();
	let ignored = cfg.ignored_certs();
	let new = tokens
		.iter()
		.find(|(_, i)| i.valid_now() && i.logon && !known.contains(&i.sha256()) && !ignored.contains(&i.sha256()));
	if let (Some((c, i)), true) = (new, interactive) {
		eprintln!("The token has a certificate no profile uses yet:\n  {}", i.describe());
		const SETUP: &str = "Set up a profile for it";
		const LATER: &str = "Not now";
		const NEVER: &str = "Don't ask again for this certificate";
		match prompt::select("What now?", vec![SETUP, LATER, NEVER])? {
			SETUP => {
				let n = setup::run(cfg, setup::Opts { token: Some((c.clone(), CertInfo::parse(&i.der)?)), ..Default::default() })?;
				let p = cfg.load(&n)?.context("profile vanished")?;
				return Ok((n, p));
			}
			NEVER => {
				cfg.ignore_cert(&i.sha256(), &i.describe())?;
				eprintln!("Ignoring it from now on (undo: remove it from {}).", cfg.ignored_path().display());
			}
			_ => {}
		}
	}
	// 3. profiles with key files
	let files: Vec<_> = profiles.iter().filter(|(_, p)| matches!(p.cert, CertSource::Files { .. })).cloned().collect();
	match files.len() {
		1 => return Ok(files.into_iter().next().unwrap()),
		n if n > 1 => return choose(files, interactive),
		_ => {}
	}
	if let Some((_, p)) = profiles.first() {
		if let CertSource::Token { subject, .. } = &p.cert {
			if profiles.len() == 1 {
				bail!("plug in the Rutoken S with the certificate of {subject}");
			}
		}
		bail!("plug in your Rutoken S, or choose a profile with --profile (see gost-rdp profiles)");
	}
	// 4. nothing yet
	if !interactive {
		bail!("not set up yet; run gost-rdp in a terminal once");
	}
	eprintln!("gost-rdp is not set up yet. A few questions, then it connects.\n");
	let n = setup::run(cfg, setup::Opts::default())?;
	let p = cfg.load(&n)?.context("profile vanished")?;
	Ok((n, p))
}

fn choose(list: Vec<(String, Profile)>, interactive: bool) -> Result<(String, Profile)> {
	if !interactive {
		let names: Vec<_> = list.iter().map(|(n, _)| n.as_str()).collect();
		bail!("several profiles fit ({}); choose one with --profile", names.join(", "));
	}
	struct Item(String, Profile);
	impl std::fmt::Display for Item {
		fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
			write!(f, "{}: {} at {}", self.0, self.1.account(), self.1.host)
		}
	}
	let items = list.into_iter().map(|(n, p)| Item(n, p)).collect();
	let Item(n, p) = prompt::select("Profile:", items)?;
	Ok((n, p))
}

/// Asks for the PIN and reads the key off the token.
fn unlock(c: &TokenContainer, info: &CertInfo) -> Result<PrivateKey> {
	let mut error: Option<String> = None;
	loop {
		let (tries, recheck) = match token::pin_tries(c) {
			Ok(tries) => (tries, false),
			Err(PinError::Retry(e)) => {
				error.get_or_insert_with(|| format!("{e:#}"));
				(None, true)
			}
			Err(PinError::Fatal(e)) => return Err(e),
		};
		check_pin_tries(tries)?;
		let left = tries.map(|t| format!(" ({t} attempts left)")).unwrap_or_default();
		let desc = format!("Rutoken S PIN for {}{left}", info.subject);
		let Some(pin) = prompt::secret("gost-rdp", &desc, "PIN:", error.as_deref())? else {
			bail!("cancelled");
		};
		// Check again before VERIFY if the card couldn't report its attempts earlier.
		if recheck {
			match token::pin_tries(c) {
				Ok(tries) => check_pin_tries(tries)?,
				Err(PinError::Retry(e)) => {
					error = Some(format!("{e:#}"));
					continue;
				}
				Err(PinError::Fatal(e)) => return Err(e),
			}
		}
		let mut ask_password = || prompt::secret("gost-rdp", "The key container has a password of its own.", "Password:", None);
		match token::read_key(c, &pin, &mut ask_password) {
			Ok(PinResult::Key(k)) => {
				if !info.der.windows(64).any(|w| w == k.public) {
					bail!("the key on the token does not match its certificate");
				}
				return Ok(k);
			}
			Ok(PinResult::WrongPin { tries_left }) => {
				error = Some(match tries_left {
					Some(t) => format!("Wrong PIN, {t} attempts left."),
					None => "Wrong PIN.".into(),
				});
			}
			Err(PinError::Retry(e)) => error = Some(format!("{e:#}")),
			Err(PinError::Fatal(e)) => return Err(e),
		}
	}
}

fn check_pin_tries(tries: Option<u8>) -> Result<()> {
	let Some(t) = tries else { return Ok(()) };
	if t == 0 {
		bail!(token::PIN_BLOCKED);
	}
	if t <= 2 && !prompt::confirm_pin_attempt(&format!("Only {t} PIN attempt(s) left before the token locks. Go on?"))? {
		bail!("cancelled");
	}
	Ok(())
}

fn list_profiles(cfg: &Config) -> Result<()> {
	migrate(cfg)?;
	let profiles = cfg.load_all()?;
	if profiles.is_empty() {
		println!("No profiles yet; run gost-rdp setup.");
	}
	let tokens = token_certs();
	for (n, p) in profiles {
		let src = match &p.cert {
			CertSource::Token { sha256, subject } => {
				let here = if tokens.iter().any(|(_, i)| i.sha256() == *sha256) { "plugged in" } else { "not plugged in" };
				format!("token: {subject} ({here})")
			}
			CertSource::Files { cert, .. } => format!("file: {}", cert.display()),
		};
		println!("{n}: {} at {} via {}\n    {src}", p.account(), p.host, p.gateway);
	}
	println!("(in {})", cfg.profiles_dir().display());
	Ok(())
}

fn list_tokens() -> Result<()> {
	let v = token_certs();
	if v.is_empty() {
		println!("No certificates found on a Rutoken S: {}.", token::hint());
	}
	for (c, i) in v {
		let note = if !i.logon { " [not for logon]" } else { "" };
		println!("{}: {}{note}\n    container {}, SHA-256 {}", c.reader_name(), i.describe(), c.name, i.sha256());
		if let Some(u) = &i.upn {
			println!("    UPN {u}");
		}
	}
	Ok(())
}

