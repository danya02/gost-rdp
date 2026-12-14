//! Starting xfreerdp. Key material from a token goes through memfds (anonymous memory files):
//! FreeRDP opens them as /dev/fd/N, which re-opens the memory file, so a reconnect can load the
//! key again, and nothing ever has a name on a filesystem.

use anyhow::{bail, Context, Result};
use rustix::fs::{fcntl_add_seals, memfd_create, MemfdFlags, SealFlags};
use rustix::io::{fcntl_setfd, FdFlags};
use rustix::process::{getpid, getppid, set_parent_process_death_signal, Signal};
use std::fs::File;
use std::io::{Seek, Write};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::Command;
use zeroize::Zeroizing;

use crate::profile::{AskPassword, Config, Profile};
use crate::prompt;

pub fn prefix() -> PathBuf {
	std::env::var_os("GOST_RDP_PREFIX").map(PathBuf::from).unwrap_or_else(|| "/opt/gost-rdp".into())
}

/// A sealed memory file passed to the FreeRDP child.
fn memfd(name: &str, data: &[u8]) -> Result<File> {
	let fd = memfd_create(name, MemfdFlags::ALLOW_SEALING | MemfdFlags::CLOEXEC).context("memfd_create")?;
	let mut f = File::from(fd);
	f.write_all(data)?;
	f.rewind()?;
	fcntl_add_seals(&f, SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL)
		.context("sealing a memfd")?;
	Ok(f)
}

pub enum Credentials {
	Files { cert: PathBuf, key: PathBuf },
	Memory { cert_pem: Zeroizing<String>, key_pem: Zeroizing<String> },
}

fn lookup_password(account: &str) -> Option<Zeroizing<String>> {
	let out = Command::new("secret-tool")
		.args(["lookup", "rdp-user", account])
		.stdin(std::process::Stdio::null())
		.stderr(std::process::Stdio::null())
		.output()
		.ok()?;
	let pw = Zeroizing::new(String::from_utf8(out.stdout).ok()?);
	(out.status.success() && !pw.is_empty()).then_some(pw)
}

/// Options with which the user gives FreeRDP the password themselves.
fn gives_password(arg: &str) -> bool {
	let name = arg.strip_prefix('/').and_then(|a| a.split(':').next());
	matches!(name, Some("p" | "from-stdin"))
}

/// Whether the client can ask for the password itself: sdl-freerdp has a login window,
/// xfreerdp needs a terminal.
fn client_asks(p: &Profile) -> bool {
	p.client.contains("sdl") || prompt::interactive()
}

/// Asks for the Windows password, or returns None if cancelled.
fn password(p: &Profile, mut error: Option<&str>) -> Result<Option<Zeroizing<String>>> {
	let desc = format!("Windows password of {} on {}", p.account(), p.host);
	loop {
		match prompt::secret("gost-rdp", &desc, "Password:", error)? {
			Some(pw) if pw.is_empty() => error = Some("The password is empty."),
			answer => return Ok(answer),
		}
	}
}

pub fn run(cfg: &Config, p: &Profile, creds: Credentials, cli_args: &[String]) -> Result<i32> {
	let (cert, key, credential_files) = match creds {
		Credentials::Files { cert, key } => {
			for f in [&cert, &key] {
				File::open(f).with_context(|| format!("cannot read {}", f.display()))?;
			}
			(cert.display().to_string(), key.display().to_string(), None)
		}
		Credentials::Memory { cert_pem, key_pem } => {
			let files = [memfd("gost-rdp-cert", cert_pem.as_bytes())?, memfd("gost-rdp-key", key_pem.as_bytes())?];
			let [cert, key] = files.each_ref().map(|f| format!("/dev/fd/{}", f.as_raw_fd()));
			(cert, key, Some(files))
		}
	};
	if cert.contains(',') || key.contains(',') {
		bail!("certificate and key paths must not contain commas");
	}
	let mut args = vec![
		format!("/v:{}", p.host),
		format!("/gateway:g:{},type:http,extauth-sc,sc-cert:{cert},sc-key:{key}", p.gateway),
		// GOST suites are only offered at security level 0.
		"/tls:seclevel:0".into(),
		"/tls:ciphers:GOST2012-KUZNYECHIK-KUZNYECHIKOMAC:DEFAULT".into(),
		// Some RDP hosts drop OpenSSL's TLS 1.3 ClientHello inside the tunnel.
		"/tls:enforce:1.2".into(),
		format!("/u:{}", p.user),
		// remote desktop follows the window size; sound plays here instead of a fake device
		"/dynamic-resolution".into(),
		"/sound".into(),
		"/auto-reconnect".into(),
	];
	if !p.domain.is_empty() {
		args.push(format!("/d:{}", p.domain));
	}
	// No KDC is reachable from outside, so Kerberos only delays the NTLM fallback.
	if !p.kerberos {
		args.push("/auth-pkg-list:!kerberos,!u2u".into());
	}
	if !p.grab_keyboard {
		args.push("-grab-keyboard".into());
	}
	if let Some(fp) = &p.host_fingerprint {
		args.push(format!("/cert:deny,fingerprint:{fp}"));
	}
	let extra_args = p.extra_args.iter().chain(cli_args);
	let supplied = extra_args.clone().any(|a| gives_password(a));
	let mut pw = if supplied { None } else { lookup_password(&p.account()) };
	let from_keyring = pw.is_some();
	if !supplied && !from_keyring && p.ask_password == AskPassword::GostRdp {
		if prompt::can_ask_secret() {
			pw = Some(password(p, None)?.context("cancelled")?);
		} else {
			eprintln!("gost-rdp: no terminal and no pinentry to ask for the Windows password; {} will ask", p.client);
		}
	}

	let prefix = prefix();
	let client = prefix.join("bin").join(&p.client);
	let openssl_conf = prefix.join("etc/openssl-gost.cnf");
	let mut certs_path = cfg.certs_dir().into_os_string();
	certs_path.push(":/etc/ssl/certs");
	// When Windows rejects the password, gost-rdp asks again itself; otherwise the client does.
	let we_ask_again = !supplied && (p.ask_password == AskPassword::GostRdp || from_keyring) && prompt::can_ask_secret();
	let parent = getpid();
	let credential_fds = credential_files.as_ref().map(|files| files.each_ref().map(AsRawFd::as_raw_fd));
	loop {
		// Arguments go through an fd instead of argv so the password isn't visible in ps.
		let args_file = {
			let password_arg = pw.take().map(|pw| Zeroizing::new(format!("/p:{}", pw.as_str())));
			let mut list = Zeroizing::new(String::new());
			for a in args.iter().map(String::as_str)
				.chain(password_arg.iter().map(|a| a.as_str()))
				.chain(extra_args.clone().map(String::as_str))
			{
				if a.contains('\n') {
					bail!("arguments must not contain newlines");
				}
				list.push_str(a);
				list.push('\n');
			}
			memfd("gost-rdp-args", list.as_bytes())?
		};
		let args_fd = args_file.as_raw_fd();
		let mut cmd = Command::new(&client);
		cmd.arg(format!("/args-from:fd:{args_fd}"))
			// Trust the CAs added by gost-rdp setup alongside the system store.
			.env("OPENSSL_CONF", &openssl_conf)
			.env("SSL_CERT_DIR", &certs_path);
		// FreeRDP honours HTTP(S)_PROXY; the gateway is reached directly.
		for v in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"] {
			cmd.env_remove(v);
		}
		// Our FreeRDP patch then skips sdl-freerdp's error dialog for a rejected password: our
		// prompt follows at once and says why.
		if we_ask_again {
			cmd.env("FREERDP_LAUNCHER_RETRIES_LOGON", "1");
		} else {
			cmd.env_remove("FREERDP_LAUNCHER_RETRIES_LOGON");
		}
		// The files stay open through spawn. Only the FreeRDP child inherits their fds.
		unsafe {
			cmd.pre_exec(move || {
				set_parent_process_death_signal(Some(Signal::TERM))?;
				if getppid() != Some(parent) {
					return Err(rustix::io::Errno::SRCH.into());
				}
				for fd in [args_fd].into_iter().chain(credential_fds.into_iter().flatten()) {
					fcntl_setfd(BorrowedFd::borrow_raw(fd), FdFlags::empty())?;
				}
				Ok(())
			});
		}
		let mut child = cmd.spawn().with_context(|| format!("cannot run {}", client.display()))?;
		let status = child.wait().with_context(|| format!("cannot wait for {}", client.display()))?;
		drop(args_file);

		let Some(code) = status.code() else {
			return Ok(128 + status.signal().expect("child exited without a code or signal"));
		};
		// FreeRDP's LOGON_FAILURE and CONNECT_WRONG_PASSWORD: the server's verdict on the password.
		// Not AUTH_FAILURE (132): FreeRDP also uses it when the gateway refuses the certificate
		// or NLA can't start, and a new password wouldn't help there.
		if supplied || !matches!(code, 134 | 154) {
			return Ok(code);
		}
		if we_ask_again {
			let Some(answer) = password(p, Some("Windows rejected the password."))? else {
				return Ok(code);
			};
			pw = Some(answer);
		} else if !client_asks(p) {
			// Nobody could give a different password: relaunching would only fail again.
			return Ok(code);
		}
		eprintln!("gost-rdp: retrying the Windows logon");
	}
}

#[cfg(test)]
mod tests {
	#[test]
	fn memfd_reopens_from_start() {
		use std::os::fd::AsRawFd;

		let file = super::memfd("t", b"hello").unwrap();
		let fd = file.as_raw_fd();
		for _ in 0..2 {
			assert_eq!(std::fs::read(format!("/proc/self/fd/{fd}")).unwrap(), b"hello");
		}
		assert!(std::fs::OpenOptions::new().write(true).open(format!("/proc/self/fd/{fd}")).and_then(|mut f| std::io::Write::write_all(&mut f, b"x")).is_err());
	}

	#[test]
	fn password_options() {
		for a in ["/p:secret", "/p", "/from-stdin", "/from-stdin:force"] {
			assert!(super::gives_password(a), "{a}");
		}
		for a in ["/pth:abc", "/port:3389", "/f", "-grab-keyboard", "p:x"] {
			assert!(!super::gives_password(a), "{a}");
		}
	}
}
