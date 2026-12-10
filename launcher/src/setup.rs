//! The setup wizard: certificate (token, PFX or PEM files), gateway and its CA, work PC, account,
//! password in the keyring. Options given on the command line skip their question, so it also
//! works unattended.

use anyhow::{bail, Context, Result};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::cert::{der_from_pem_or_der, CertInfo};
use crate::launch::prefix;
use crate::profile::{check_name, AskPassword, CertSource, Config, Profile};
use crate::prompt;
use crate::token::{self, TokenContainer};

#[derive(Default)]
pub struct Opts {
	pub profile: Option<String>,
	pub gateway: Option<String>,
	pub cas: Vec<PathBuf>,
	pub ca_sha256: Option<String>,
	pub pfx: Option<PathBuf>,
	pub cert: Option<PathBuf>,
	pub key: Option<PathBuf>,
	pub host: Option<String>,
	pub user: Option<String>,
	pub domain: Option<String>,
	/// Answer to "Send Windows-key shortcuts to the work PC?"
	pub windows_keys: Option<bool>,
	/// Who asks for the Windows password when the keyring doesn't have it
	pub ask_password: Option<AskPassword>,
	/// Use this token container (from the connect flow) without asking.
	pub token: Option<(TokenContainer, CertInfo)>,
}

/// The FreeRDP clients the package ships in /opt/gost-rdp/bin.
const CLIENTS: [&str; 2] = ["xfreerdp", "sdl-freerdp"];

enum CertChoice {
	Token(TokenContainer, CertInfo),
	Keep(CertSource, String),
	Pfx,
	Files,
}

impl fmt::Display for CertChoice {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			CertChoice::Token(_, i) => write!(f, "On the token: {}", i.describe()),
			CertChoice::Keep(_, d) => write!(f, "Keep the current one: {d}"),
			CertChoice::Pfx => write!(f, "Import a PFX file exported from Windows (CryptoPro)"),
			CertChoice::Files => write!(f, "Use PEM certificate and key files"),
		}
	}
}

fn expand(p: &str) -> PathBuf {
	match (p.strip_prefix("~/"), std::env::var_os("HOME")) {
		(Some(rest), Some(home)) => PathBuf::from(home).join(rest),
		_ => PathBuf::from(p),
	}
}

fn absolute(p: &Path) -> PathBuf {
	std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
}

fn need(v: Option<String>, what: &str) -> Result<String> {
	v.filter(|s| !s.is_empty())
		.with_context(|| format!("{what} is not set; run gost-rdp setup in a terminal, or pass it as an option"))
}

/// Describes a CertSource for "keep the current one".
fn describe_source(src: &CertSource) -> String {
	match src {
		CertSource::Token { subject, .. } => format!("{subject} (token)"),
		CertSource::Files { cert, .. } => match fs::read(cert).ok().and_then(|d| CertInfo::parse(&der_from_pem_or_der(&d).ok()?).ok()) {
			Some(i) => i.describe(),
			None => cert.display().to_string(),
		},
	}
}

pub fn run(cfg: &Config, mut o: Opts) -> Result<String> {
	let interactive = prompt::interactive();
	let others = cfg.load_all()?;
	// with a single profile, plain `gost-rdp setup` changes that one (e.g. a renewed certificate)
	if o.profile.is_none() && o.token.is_none() && others.len() == 1 {
		eprintln!("(For an additional profile: gost-rdp setup --profile NAME)");
		o.profile = Some(others[0].0.clone());
	}
	let existing = match &o.profile {
		Some(n) => {
			check_name(n)?;
			cfg.load(n)?
		}
		None => None,
	};
	if let Some(n) = &o.profile {
		if existing.is_some() {
			eprintln!("Changing profile {n}; Enter keeps the current answers.");
		}
	}

	// 1. Certificate and key
	let (cert_source, info) = choose_cert(cfg, &mut o, existing.as_ref(), interactive)?;
	if let Some(i) = &info {
		eprintln!("Certificate: {}", i.describe());
	}
	let upn_user = info.as_ref().and_then(|i| i.upn.clone().or(i.email.clone()));
	let (upn_local, upn_domain) = match upn_user.as_deref().and_then(|u| u.split_once('@')) {
		Some((l, d)) => (l.to_string(), d.split('.').next().unwrap_or("").to_uppercase()),
		None => (String::new(), String::new()),
	};
	let other = |f: fn(&Profile) -> &String| others.iter().map(|(_, p)| f(p).clone()).find(|s| !s.is_empty()).unwrap_or_default();

	// 2. Gateway and its CA
	let gateway = match o.gateway.take() {
		Some(g) => g,
		None if interactive => prompt::required(
			"RD gateway:",
			&existing.as_ref().map(|p| p.gateway.clone()).unwrap_or_else(|| other(|p| &p.gateway)),
			Some("host name of the Remote Desktop gateway, as in mstsc's advanced settings"),
		)?,
		None => need(existing.as_ref().map(|p| p.gateway.clone()).or(Some(other(|p| &p.gateway))), "the gateway (--gateway)")?,
	};
	let have_ca = fs::read_dir(cfg.certs_dir())
		.map(|rd| rd.flatten().any(|e| e.file_name().to_string_lossy().starts_with("ca-")))
		.unwrap_or(false);
	if o.cas.is_empty() && !have_ca && interactive {
		let f = prompt::text(
			"Gateway's CA certificate file:",
			"",
			Some("PEM or DER file from your IT department; leave empty if the gateway's CA is a public one"),
		)?;
		if !f.is_empty() {
			o.cas.push(expand(&f));
		}
	}
	if o.ca_sha256.is_some() && o.cas.len() != 1 {
		bail!("--ca-sha256 needs exactly one --ca");
	}
	for ca in &o.cas {
		add_ca(cfg, ca, o.ca_sha256.as_deref(), interactive)?;
	}

	// 3. Account and PC
	let ex = |f: fn(&Profile) -> &String| existing.as_ref().map(|p| f(p).clone()).filter(|s| !s.is_empty());
	let user = match o.user.take() {
		Some(u) => u,
		None if interactive => prompt::required(
			"Windows login:",
			&ex(|p| &p.user).unwrap_or(upn_local.clone()),
			Some("without the domain; the default comes from the certificate"),
		)?,
		None => need(ex(|p| &p.user).or(Some(upn_local.clone())), "the login (--user)")?,
	};
	let domain_default = ex(|p| &p.domain).unwrap_or_else(|| if upn_domain.is_empty() { other(|p| &p.domain) } else { upn_domain.clone() });
	let domain = match o.domain.take() {
		Some(d) => d,
		None if interactive => prompt::text("Domain:", &domain_default, Some("NetBIOS domain name, e.g. what comes before \\ in DOMAIN\\user"))?,
		None => domain_default,
	};
	let host = match o.host.take() {
		Some(h) => h,
		None if interactive => prompt::required("Work PC:", &ex(|p| &p.host).unwrap_or_default(), Some("computer name or address, as in mstsc"))?,
		None => need(ex(|p| &p.host), "the work PC (--host)")?,
	};

	// 4. Windows-key shortcuts. The question is about behaviour; the answer sets the FreeRDP client
	// and whether it may grab the keyboard. A grab makes the desktop stop handling its own shortcuts
	// while the pointer is over the session, so the ones it uses itself (in tiling compositors
	// often Win+1…9) reach Windows. Keys the desktop doesn't use reach Windows either way.
	// - yes: sdl-freerdp, which can grab everywhere: XGrabKeyboard on X11, the
	//   keyboard-shortcuts-inhibit protocol on Wayland. Right Shift+G toggles the grab, and moving
	//   the pointer out of the window releases it.
	// - no: xfreerdp with -grab-keyboard. Without that flag xfreerdp grabs on X11 and on Wayland
	//   desktops that let XWayland grab (e.g. GNOME), but not on others (e.g. Hyprland), so the client
	//   alone wouldn't make the answer true everywhere.
	// A profile edited to use some other client is left alone.
	let (old_client, old_grab) = existing.as_ref().map_or(("xfreerdp".to_string(), false), |p| (p.client.clone(), p.grab_keyboard));
	let send_keys = match o.windows_keys.take() {
		Some(v) => Some(v),
		None if !CLIENTS.contains(&old_client.as_str()) => None,
		None if interactive => Some(prompt::confirm_help(
			"Send Windows-key shortcuts (Win+1…9, Win+E, …) to the work PC?",
			old_client == "sdl-freerdp" && old_grab,
			"matters for shortcuts your desktop uses itself; yes pauses them while the pointer is over \
			 the session, and Right Shift+G switches that on and off (e.g. in fullscreen)",
		)?),
		None => None,
	};
	let (client, grab_keyboard) = match send_keys {
		Some(true) => ("sdl-freerdp".to_string(), true),
		Some(false) => ("xfreerdp".to_string(), false),
		None => (old_client, old_grab),
	};

	// 5. Profile name
	let name = match o.profile.take() {
		Some(n) => n,
		None => {
			let default = if others.is_empty() { "default".to_string() } else { user.to_lowercase() };
			loop {
				let n = if interactive {
					prompt::required("Profile name:", &default, Some("for gost-rdp --profile NAME"))?
				} else {
					default.clone()
				};
				if let Err(e) = check_name(&n) {
					if !interactive {
						return Err(e);
					}
					eprintln!("{e}");
					continue;
				}
				if cfg.path(&n).exists() && interactive && !prompt::confirm(&format!("Profile {n} exists. Replace it?"), false)? {
					continue;
				}
				break n;
			}
		}
	};

	let mut profile = Profile {
		gateway,
		host,
		user,
		domain,
		cert: cert_source,
		host_fingerprint: existing.as_ref().and_then(|p| p.host_fingerprint.clone()),
		kerberos: existing.as_ref().is_some_and(|p| p.kerberos),
		client,
		grab_keyboard,
		ask_password: o.ask_password.or(existing.as_ref().map(|p| p.ask_password)).unwrap_or_default(),
		extra_args: existing.as_ref().map(|p| p.extra_args.clone()).unwrap_or_default(),
	};
	let path = cfg.save(&name, &profile)?;
	eprintln!("Saved {}", path.display());
	if profile.host_fingerprint.is_none() {
		eprintln!(
			"The first connection shows the work PC's certificate and asks whether to trust it; Y remembers it.\n\
			 (Using the PC's full name, e.g. pc.example.com, avoids a name mismatch warning there.)"
		);
	}

	// 6. Password: in the keyring, or who asks for it on each connection
	if interactive && !store_password(&profile.account())? && o.ask_password.is_none() {
		let ask = ask_password_question(&profile)?;
		if ask != profile.ask_password {
			profile.ask_password = ask;
			cfg.save(&name, &profile)?;
		}
	}
	Ok(name)
}

struct AskChoice(AskPassword, String);

impl fmt::Display for AskChoice {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		f.write_str(&self.1)
	}
}

/// "Who asks for the password?" The client's way depends on the client the profile uses.
fn ask_password_question(p: &Profile) -> Result<AskPassword> {
	let client_way = match p.client.as_str() {
		"xfreerdp" => "xfreerdp, in the terminal (it can't without one, e.g. from a desktop launcher)".to_string(),
		"sdl-freerdp" => "sdl-freerdp, in a login window of its own, also in a terminal".to_string(),
		c => format!("{c} itself"),
	};
	let options = vec![
		AskChoice(AskPassword::GostRdp, "gost-rdp, like the PIN: in the terminal, or in a pinentry window without one".into()),
		AskChoice(AskPassword::Freerdp, client_way),
	];
	let start = options.iter().position(|o| o.0 == p.ask_password).unwrap_or(0);
	let choice = prompt::select_from(
		"Who should ask for the Windows password when you connect?",
		options,
		start,
		"ask_password in the profile; either way it is only kept in memory",
	)?;
	Ok(choice.0)
}

fn choose_cert(
	cfg: &Config,
	o: &mut Opts,
	existing: Option<&Profile>,
	interactive: bool,
) -> Result<(CertSource, Option<CertInfo>)> {
	if let Some((_, i)) = o.token.take() {
		return Ok(token_source(i));
	}
	if let Some(pfx) = o.pfx.take() {
		return import_pfx(cfg, &pfx);
	}
	if let (Some(c), Some(k)) = (o.cert.take(), o.key.take()) {
		return files_source(&c, &k);
	}
	let found = token::scan().unwrap_or_else(|e| {
		eprintln!("Could not look for tokens: {e:#}");
		Vec::new()
	});
	let mut choices = Vec::new();
	let mut skipped = Vec::new();
	for c in found {
		let Some(der) = &c.header.cert else { continue };
		match CertInfo::parse(der) {
			Ok(i) if i.valid_now() && i.logon => choices.push(CertChoice::Token(c, i)),
			Ok(i) => skipped.push(i.describe()),
			Err(_) => {}
		}
	}
	if !interactive {
		let mut tokens: Vec<_> = choices.into_iter().filter_map(|c| if let CertChoice::Token(c, i) = c { Some((c, i)) } else { None }).collect();
		if let Some(p) = existing {
			return Ok((p.cert.clone(), None));
		}
		if tokens.len() == 1 {
			let (_, i) = tokens.pop().unwrap();
			return Ok(token_source(i));
		}
		bail!("no certificate chosen; pass --pfx FILE or --cert/--key, or plug in a token with one certificate");
	}
	if choices.is_empty() {
		eprintln!("No certificate found on a Rutoken S: {}.", token::hint());
	}
	for s in &skipped {
		eprintln!("Not offered (expired or not for logon): {s}");
	}
	if let Some(p) = existing {
		choices.insert(0, CertChoice::Keep(p.cert.clone(), describe_source(&p.cert)));
	}
	choices.push(CertChoice::Pfx);
	choices.push(CertChoice::Files);
	match prompt::select("Client certificate for the gateway:", choices)? {
		CertChoice::Token(_, i) => Ok(token_source(i)),
		CertChoice::Keep(src, _) => Ok((src, None)),
		CertChoice::Pfx => {
			let f = prompt::required("PFX file:", "", None)?;
			import_pfx(cfg, &expand(&f))
		}
		CertChoice::Files => {
			let c = prompt::required("Certificate file (PEM):", "", None)?;
			let k = prompt::required("Private key file (PEM):", "", None)?;
			files_source(&expand(&c), &expand(&k))
		}
	}
}

fn token_source(i: CertInfo) -> (CertSource, Option<CertInfo>) {
	(CertSource::Token { sha256: i.sha256(), subject: i.subject.clone() }, Some(i))
}

fn files_source(cert: &Path, key: &Path) -> Result<(CertSource, Option<CertInfo>)> {
	let data = fs::read(cert).with_context(|| format!("cannot read {}", cert.display()))?;
	let info = CertInfo::parse(&der_from_pem_or_der(&data)?).with_context(|| format!("{}", cert.display()))?;
	fs::File::open(key).with_context(|| format!("cannot read {}", key.display()))?;
	Ok((CertSource::Files { cert: absolute(cert), key: absolute(key) }, Some(info)))
}

/// gost-rdp-import-pfx into keys/<certificate hash>/client.{crt,key}.
fn import_pfx(cfg: &Config, pfx: &Path) -> Result<(CertSource, Option<CertInfo>)> {
	fs::File::open(pfx).with_context(|| format!("cannot read {}", pfx.display()))?;
	let keys = cfg.keys_dir();
	cfg.mkdir(&keys)?;
	let tmp = keys.join(format!("import.{}", std::process::id()));
	let _ = fs::remove_dir_all(&tmp);
	// its "wrote <dir>" line would name the temporary directory; the final one is printed below
	let mut child = Command::new("gost-rdp-import-pfx")
		.arg(pfx)
		.arg(&tmp)
		.stdout(Stdio::piped())
		.spawn()
		.context("cannot run gost-rdp-import-pfx")?;
	for line in std::io::BufRead::lines(std::io::BufReader::new(child.stdout.take().unwrap())) {
		let line = line?;
		if !line.starts_with("wrote ") {
			println!("{line}");
		}
	}
	let st = child.wait()?;
	if !st.success() {
		let _ = fs::remove_dir_all(&tmp);
		bail!("importing {} failed", pfx.display());
	}
	let data = fs::read(tmp.join("client.crt"))?;
	let info = CertInfo::parse(&der_from_pem_or_der(&data)?)?;
	let dest = keys.join(&info.sha256()[..16]);
	if dest.exists() {
		fs::remove_dir_all(&dest)?; // same certificate, so the same key
	}
	fs::rename(&tmp, &dest)?;
	eprintln!("Stored as {}/client.crt and client.key", dest.display());
	Ok((CertSource::Files { cert: dest.join("client.crt"), key: dest.join("client.key") }, Some(info)))
}

fn add_ca(cfg: &Config, file: &Path, want_sha256: Option<&str>, interactive: bool) -> Result<()> {
	let data = fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
	let info = CertInfo::parse(&der_from_pem_or_der(&data)?).with_context(|| format!("{} is not a certificate", file.display()))?;
	if !info.is_ca {
		bail!("{} is not a CA certificate", file.display());
	}
	let fp = info.sha256_colons();
	eprintln!("\nCA: {}\nIssued by: {}\nValid until: {}\nSHA-256: {fp}", info.subject, info.issuer, info.expires());
	match want_sha256 {
		Some(w) => {
			let w: String = w.chars().filter(|c| c.is_ascii_hexdigit()).collect();
			if !w.eq_ignore_ascii_case(&fp.replace(':', "")) {
				bail!("the fingerprint of {} is not the expected one, not trusting it", file.display());
			}
		}
		None if interactive => {
			eprintln!("Anyone holding this CA's key can impersonate the gateway. Compare the fingerprint with");
			eprintln!("one you got from your IT department some other way than the file itself.");
			if !prompt::confirm("Trust this CA for gost-rdp?", false)? {
				bail!("CA not trusted");
			}
		}
		None => bail!("pass --ca-sha256 to trust a CA without a terminal"),
	}
	let dir = cfg.certs_dir();
	cfg.mkdir(&dir)?;
	fs::write(dir.join(format!("ca-{}.pem", fp.replace(':', ""))), info.pem().as_bytes())?;
	// OpenSSL looks CAs up by subject hash links.
	let st = Command::new("openssl")
		.arg("rehash")
		.arg(&dir)
		.env("OPENSSL_CONF", prefix().join("etc/openssl-gostprov.cnf"))
		.status()
		.context("cannot run openssl rehash")?;
	if !st.success() {
		bail!("openssl rehash {} failed", dir.display());
	}
	Ok(())
}

/// Offers to put the password in the keyring. True if it is there.
fn store_password(account: &str) -> Result<bool> {
	let have_tool = Command::new("secret-tool").arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok();
	if !have_tool {
		eprintln!("secret-tool (libsecret) is not installed, so the Windows password is asked for on each connection.");
		return Ok(false);
	}
	let known = Command::new("secret-tool")
		.args(["lookup", "rdp-user", account])
		.stdout(Stdio::null())
		.stderr(Stdio::null())
		.status()
		.is_ok_and(|s| s.success());
	if known {
		eprintln!("The keyring already has the password of {account}.");
		return Ok(true);
	}
	if !prompt::confirm(&format!("Save the Windows password of {account} in the keyring? (otherwise it is asked for every time)"), true)? {
		return Ok(false);
	}
	let pw = prompt::new_password("Windows password:")?;
	let mut child = Command::new("secret-tool")
		.args(["store", &format!("--label=RDP {account}"), "rdp-user", account])
		.stdin(Stdio::piped())
		.spawn()?;
	child.stdin.take().unwrap().write_all(pw.as_bytes())?;
	if !child.wait()?.success() {
		eprintln!("Could not store it (is a keyring running? see the README), so it is asked for on each connection.");
		return Ok(false);
	}
	Ok(true)
}
