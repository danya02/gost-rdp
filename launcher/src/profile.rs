//! Profiles: one TOML file per connection in $XDG_CONFIG_HOME/gost-rdp/profiles/NAME.toml.
//! Shared between profiles: certs/ (trusted gateway CAs) and keys/ (keys imported from PFX files).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Profile {
	/// RD gateway host name
	pub gateway: String,
	/// Work PC, as in mstsc
	pub host: String,
	/// Windows login (without the domain)
	pub user: String,
	#[serde(default, skip_serializing_if = "String::is_empty")]
	pub domain: String,
	/// Pinned RDP certificate of the PC, e.g. "sha256:c0:34:..."
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub host_fingerprint: Option<String>,
	/// Try Kerberos before NTLM (only useful where a KDC is reachable)
	#[serde(default, skip_serializing_if = "std::ops::Not::not")]
	pub kerberos: bool,
	/// xfreerdp (X11/XWayland) or sdl-freerdp (SDL3, native Wayland). Setup's Windows-key
	/// question sets it together with grab_keyboard.
	#[serde(default = "default_client")]
	pub client: String,
	/// false: never grab the keyboard (-grab-keyboard), so the desktop keeps its shortcuts.
	/// true: the client's default, which grabs where it can (see setup.rs, step 4).
	#[serde(default = "yes", skip_serializing_if = "is_true")]
	pub grab_keyboard: bool,
	/// Who asks for the Windows password when the keyring doesn't have it
	#[serde(default)]
	pub ask_password: AskPassword,
	/// More xfreerdp options for every connection
	#[serde(default)]
	pub extra_args: Vec<String>,
	pub cert: CertSource,
}

fn default_client() -> String {
	"xfreerdp".into()
}

fn yes() -> bool {
	true
}

fn is_true(b: &bool) -> bool {
	*b
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Default)]
pub enum AskPassword {
	/// gost-rdp, like the token PIN: in the terminal, or with pinentry without one
	#[default]
	#[serde(rename = "gost-rdp")]
	GostRdp,
	/// The FreeRDP client: xfreerdp in the terminal, sdl-freerdp in a login window of its own
	#[serde(rename = "freerdp")]
	Freerdp,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum CertSource {
	/// A certificate and key on a Rutoken S, found by the certificate's SHA-256.
	Token {
		sha256: String,
		/// Who the certificate is for, to say which token to plug in.
		#[serde(default)]
		subject: String,
	},
	/// PEM files (gost-rdp-import-pfx makes them from a Windows PFX export).
	Files { cert: PathBuf, key: PathBuf },
}

impl Profile {
	pub fn account(&self) -> String {
		if self.domain.is_empty() {
			self.user.clone()
		} else {
			format!("{}\\{}", self.domain, self.user)
		}
	}
}

pub struct Config {
	pub dir: PathBuf,
}

const HEADER: &str = "\
# gost-rdp profile. Change it with `gost-rdp setup --profile NAME` or edit it here.
# extra_args takes more xfreerdp options, e.g.
#   extra_args = [\"/microphone\", \"/drive:Downloads,/home/me/Downloads\", \"/multimon\"]
# Setup's \"Send Windows-key shortcuts to the work PC?\" sets client and grab_keyboard:
#   yes: client = \"sdl-freerdp\", which grabs the keyboard while the pointer is over the session,
#        so shortcuts your desktop uses itself (Win+1…9, …) go to the PC; Right Shift+G toggles it
#   no:  client = \"xfreerdp\" and grab_keyboard = false, so your desktop keeps them
# xfreerdp without grab_keyboard = false grabs too, but only on X11 and some Wayland desktops.
# ask_password: who asks for the Windows password when the keyring doesn't have it
#   \"gost-rdp\": gost-rdp, like the token PIN: in the terminal, or with pinentry without one
#   \"freerdp\":  the client: xfreerdp in the terminal (it can't without one),
#               sdl-freerdp in a login window of its own
";

impl Config {
	pub fn new() -> Result<Config> {
		let dir = match std::env::var_os("GOST_RDP_CONFIG_DIR") {
			Some(d) => PathBuf::from(d),
			None => {
				let base = std::env::var_os("XDG_CONFIG_HOME")
					.map(PathBuf::from)
					.filter(|p| p.is_absolute())
					.or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
					.context("HOME is not set")?;
				base.join("gost-rdp")
			}
		};
		Ok(Config { dir })
	}

	pub fn profiles_dir(&self) -> PathBuf {
		self.dir.join("profiles")
	}
	pub fn certs_dir(&self) -> PathBuf {
		self.dir.join("certs")
	}
	pub fn keys_dir(&self) -> PathBuf {
		self.dir.join("keys")
	}

	pub fn mkdir(&self, p: &Path) -> Result<()> {
		fs::DirBuilder::new().recursive(true).mode(0o700).create(p).with_context(|| format!("cannot create {}", p.display()))
	}

	pub fn path(&self, name: &str) -> PathBuf {
		self.profiles_dir().join(format!("{name}.toml"))
	}

	/// All profiles, sorted by name.
	pub fn load_all(&self) -> Result<Vec<(String, Profile)>> {
		let mut out = Vec::new();
		let rd = match fs::read_dir(self.profiles_dir()) {
			Ok(rd) => rd,
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
			Err(e) => return Err(e).context("cannot read the profiles directory"),
		};
		for e in rd {
			let p = e?.path();
			let (Some(stem), Some("toml")) = (p.file_stem().and_then(|s| s.to_str()), p.extension().and_then(|s| s.to_str()))
			else {
				continue;
			};
			out.push((stem.to_string(), self.load_path(&p)?));
		}
		out.sort_by(|a, b| a.0.cmp(&b.0));
		Ok(out)
	}

	fn load_path(&self, p: &Path) -> Result<Profile> {
		let text = fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))?;
		toml::from_str(&text).with_context(|| format!("error in {}", p.display()))
	}

	pub fn load(&self, name: &str) -> Result<Option<Profile>> {
		let p = self.path(name);
		if !p.exists() {
			return Ok(None);
		}
		self.load_path(&p).map(Some)
	}

	pub fn save(&self, name: &str, profile: &Profile) -> Result<PathBuf> {
		check_name(name)?;
		self.mkdir(&self.profiles_dir())?;
		let path = self.path(name);
		let tmp = path.with_extension("toml.tmp");
		let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
		f.write_all(HEADER.as_bytes())?;
		f.write_all(toml::to_string_pretty(profile)?.as_bytes())?;
		f.sync_all()?;
		fs::rename(&tmp, &path)?;
		Ok(path)
	}

	pub fn ignored_path(&self) -> PathBuf {
		self.dir.join("ignored-certs")
	}

	/// SHA-256 of token certificates the user doesn't want a profile for.
	pub fn ignored_certs(&self) -> Vec<String> {
		fs::read_to_string(self.ignored_path())
			.unwrap_or_default()
			.lines()
			.filter_map(|l| l.split_whitespace().next())
			.filter(|h| !h.starts_with('#'))
			.map(str::to_lowercase)
			.collect()
	}

	pub fn ignore_cert(&self, sha256: &str, describe: &str) -> Result<()> {
		self.mkdir(&self.dir)?;
		let path = self.ignored_path();
		let new = !path.exists();
		let mut f = fs::OpenOptions::new().append(true).create(true).mode(0o600).open(&path)?;
		if new {
			writeln!(f, "# Token certificates gost-rdp doesn't offer to set up (SHA-256, then a description)")?;
		}
		writeln!(f, "{sha256} {}", describe.replace('\n', " "))?;
		Ok(())
	}

	/// Turns the config file of gost-rdp 0.3 (shell syntax) into the profile "default", once.
	pub fn migrate_old(&self) -> Result<Option<String>> {
		let old = self.dir.join("config");
		if !old.exists() || self.profiles_dir().exists() {
			return Ok(None);
		}
		// The old file is a bash script; let bash evaluate it.
		let script = r#"
			HOST= USER_NAME= DOMAIN= GATEWAY= HOST_FINGERPRINT= KERBEROS=no CLIENT=xfreerdp
			CERT=$2/client.crt KEY=$2/client.key EXTRA_ARGS=()
			. "$1" >/dev/null
			printf '%s\0' "$HOST" "$USER_NAME" "$DOMAIN" "$GATEWAY" "$CERT" "$KEY" \
				"$HOST_FINGERPRINT" "$KERBEROS" "$CLIENT" "${EXTRA_ARGS[@]}""#;
		let out = std::process::Command::new("bash")
			.args(["-c", script, "bash"])
			.arg(&old)
			.arg(&self.dir)
			.stdin(std::process::Stdio::null())
			.output()
			.context("cannot run bash to read the old config")?;
		if !out.status.success() {
			bail!("cannot read {}: {}", old.display(), String::from_utf8_lossy(&out.stderr).trim());
		}
		let v: Vec<String> = String::from_utf8_lossy(&out.stdout).split('\0').map(String::from).collect();
		if v.len() < 10 || v[0].is_empty() || v[1].is_empty() || v[3].is_empty() {
			return Ok(None); // incomplete; the setup wizard will ask
		}
		let profile = Profile {
			host: v[0].clone(),
			user: v[1].clone(),
			domain: v[2].clone(),
			gateway: v[3].clone(),
			cert: CertSource::Files { cert: v[4].clone().into(), key: v[5].clone().into() },
			host_fingerprint: Some(v[6].clone()).filter(|s| !s.is_empty()),
			kerberos: v[7] == "yes",
			client: v[8].clone(),
			grab_keyboard: true,
			ask_password: AskPassword::default(),
			extra_args: v[9..].iter().filter(|s| !s.is_empty()).cloned().collect(),
		};
		self.save("default", &profile)?;
		fs::rename(&old, self.dir.join("config.0.3"))?;
		Ok(Some("default".into()))
	}
}

pub fn check_name(name: &str) -> Result<()> {
	if name.is_empty()
		|| name.starts_with('.')
		|| !name.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
	{
		bail!("profile names may contain letters, digits and - _ . @");
	}
	Ok(())
}
