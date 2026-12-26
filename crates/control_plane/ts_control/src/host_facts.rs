//! What the system says of itself, for `HostInfo`.

use std::path::Path;

/// What this device is and runs, read from the system. What can't be read is empty, and left out of what control is
/// told; nothing is guessed. The formats are those of Go's `hostinfo` package (Tailscale 1.104.4).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HostFacts {
    /// `macOS`, `iOS`, `tvOS`, or Go's `GOOS` elsewhere, such as `linux` (`version.OS`).
    pub os: String,
    /// The product version on Apple's systems, such as `15.6.1`, and the kernel's release on Linux, such as
    /// `6.12.48-amd64`.
    pub os_version: String,
    /// The Linux distribution, such as `debian`.
    pub distro: String,
    /// Its version, such as `12.5`.
    pub distro_version: String,
    /// The code name of that version, such as `bookworm`.
    pub distro_code_name: String,
    /// The machine type as `uname -m` prints it, such as `arm64`. Not on mobile systems, as in Go.
    pub machine: String,
    /// The model, such as `Mac16,1` or `Raspberry Pi 4 Model B Rev 1.2`.
    pub device_model: String,
}

/// The files that name the Linux distribution, from the root of the file system.
pub const DISTRO_FILES: [&str; 2] = ["etc/os-release", "etc/debian_version"];

impl HostFacts {
    /// Asks the system. `root` is where its files are, `/` but in tests.
    pub fn read(root: &Path) -> Self {
        let mut facts = Self {
            os: os().to_owned(),
            machine: machine(),
            ..Default::default()
        };
        if cfg!(target_os = "linux") {
            facts.os_version = kernel_release();
            facts.read_linux_files(root);
        }
        #[cfg(target_vendor = "apple")]
        facts.read_sysctls(sysctl);
        facts
    }

    /// As `linuxVersionMeta` and `deviceModelLinux` in Go's `hostinfo_linux.go`, without what it knows of appliances
    /// that have no `os-release`.
    fn read_linux_files(&mut self, root: &Path) {
        let os_release = read_text(&root.join(DISTRO_FILES[0]));
        let value = |key: &str| {
            let mut lines = os_release.lines().rev();
            let value = lines.find_map(|line| line.strip_prefix(key)?.strip_prefix('='));
            value.unwrap_or_default().trim_matches(['"', '\''])
        };
        self.distro = value("ID").to_owned();
        self.distro_version = value("VERSION_ID").to_owned();
        self.distro_code_name = value("VERSION_CODENAME").to_owned();

        if self.distro == "debian" {
            // The VERSION_ID is just "12" there, and this "12.5", or "trixie/sid" before a release.
            let version = read_text(&root.join(DISTRO_FILES[1]));
            let version = version.trim();
            if version.starts_with(|first: char| first.is_ascii_digit()) {
                self.distro_version = version.to_owned();
            } else if self.distro_code_name.is_empty() {
                self.distro_code_name = version.to_owned();
            }
        }
        let pretty_name = value("PRETTY_NAME");
        if self.distro_version.is_empty() && !pretty_name.ends_with("/sid") {
            self.distro_version = pretty_name.to_owned();
        }

        self.device_model = [
            "proc/sys/kernel/syno_hw_version",
            "sys/firmware/devicetree/base/model",
        ]
        .iter()
        .map(|path| read_text(&root.join(path)))
        .map(|model| model.trim_matches(['\0', '\r', '\n', '\t', ' ']).to_owned())
        .find(|model| !model.is_empty())
        .unwrap_or_default();
    }

    /// The version as `osVersionDarwin` in Go's `hostinfo_darwin.go`. Go gets the model from the app on Apple's
    /// systems; this is the same identifier.
    #[cfg(any(test, target_vendor = "apple"))]
    fn read_sysctls(&mut self, sysctl: impl Fn(&core::ffi::CStr) -> std::io::Result<String>) {
        let value = |name| {
            sysctl(name).unwrap_or_else(|error| {
                tracing::warn!(?name, %error, "the system does not say");
                String::new()
            })
        };
        self.os_version = value(c"kern.osproductversion");
        self.device_model = value(if cfg!(target_os = "macos") {
            c"hw.model"
        } else {
            c"hw.machine"
        });
    }
}

const fn os() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "ios") {
        "iOS"
    } else if cfg!(target_os = "tvos") {
        "tvOS"
    } else {
        std::env::consts::OS
    }
}

#[cfg(all(
    unix,
    not(any(target_os = "android", target_os = "ios", target_os = "tvos"))
))]
fn machine() -> String {
    let uname = rustix::system::uname();
    uname.machine().to_string_lossy().into_owned()
}

#[cfg(not(all(
    unix,
    not(any(target_os = "android", target_os = "ios", target_os = "tvos"))
)))]
fn machine() -> String {
    String::new()
}

#[cfg(unix)]
fn kernel_release() -> String {
    let uname = rustix::system::uname();
    uname.release().to_string_lossy().into_owned()
}

#[cfg(not(unix))]
fn kernel_release() -> String {
    String::new()
}

/// The text in a file, which is empty if there is none.
fn read_text(path: &Path) -> String {
    match std::fs::read(path) {
        Ok(text) => String::from_utf8_lossy(&text).into_owned(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "can't read what the system is");
            String::new()
        }
    }
}

#[cfg(target_vendor = "apple")]
fn sysctl(name: &core::ffi::CStr) -> std::io::Result<String> {
    let mut value = [0u8; 256];
    let mut len = value.len();
    // SAFETY: the name is a C string, and at most `len` bytes are written to `value`, which has as many.
    let result = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            &mut len,
            core::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let value = core::ffi::CStr::from_bytes_until_nul(&value).map_err(std::io::Error::other)?;
    Ok(value.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The facts from a file system with these files.
    fn linux(files: &[(&str, &str)]) -> HostFacts {
        let root = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let mut facts = HostFacts::default();
        facts.read_linux_files(root.path());
        facts
    }

    fn distro(files: &[(&str, &str)]) -> [String; 3] {
        let facts = linux(files);
        [facts.distro, facts.distro_version, facts.distro_code_name]
    }

    #[test]
    fn a_distribution_is_what_its_files_say() {
        let ubuntu = "PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n\
                      VERSION=\"24.04.3 LTS (Noble Numbat)\"\nVERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\n";
        assert_eq!(
            distro(&[
                ("etc/os-release", ubuntu),
                ("etc/debian_version", "trixie/sid\n")
            ]),
            ["ubuntu", "24.04", "noble"]
        );

        let debian = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nVERSION_ID=\"12\"\n\
                      VERSION_CODENAME=bookworm\nID=debian\n";
        assert_eq!(
            distro(&[("etc/os-release", debian), ("etc/debian_version", "12.5\n")]),
            ["debian", "12.5", "bookworm"]
        );
        assert_eq!(
            distro(&[("etc/os-release", debian)]),
            ["debian", "12", "bookworm"]
        );

        let sid = "PRETTY_NAME=\"Debian GNU/Linux trixie/sid\"\nID=debian\n";
        assert_eq!(
            distro(&[
                ("etc/os-release", sid),
                ("etc/debian_version", "trixie/sid\n")
            ]),
            ["debian", "", "trixie/sid"]
        );

        // Without versions, as Go has it.
        let arch = "NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n";
        assert_eq!(
            distro(&[("etc/os-release", arch)]),
            ["arch", "Arch Linux", ""]
        );
    }

    #[test]
    fn what_can_not_be_read_stays_empty() {
        assert_eq!(linux(&[]), HostFacts::default());

        let mut facts = HostFacts::default();
        facts.read_sysctls(|_| Err(std::io::ErrorKind::NotFound.into()));
        assert_eq!(facts, HostFacts::default());
    }

    #[test]
    fn the_model_of_a_board_ends_without_its_nul() {
        let model = (
            "sys/firmware/devicetree/base/model",
            "Raspberry Pi 4 Model B Rev 1.2\0",
        );
        assert_eq!(
            linux(&[model]).device_model,
            "Raspberry Pi 4 Model B Rev 1.2"
        );
    }

    #[test]
    fn a_mac_is_what_its_sysctls_say() {
        let mut facts = HostFacts::default();
        facts.read_sysctls(|name| match name.to_str().unwrap() {
            "kern.osproductversion" => Ok("15.6.1".to_owned()),
            "hw.model" | "hw.machine" => Ok("Mac16,1".to_owned()),
            other => panic!("{other}"),
        });
        assert_eq!(
            (&*facts.os_version, &*facts.device_model),
            ("15.6.1", "Mac16,1")
        );
    }

    /// The real system, against its own tools.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn this_system_is_read_as_its_tools_do() {
        let output = |command: &str, args: &[&str]| {
            let output = std::process::Command::new(command).args(args).output();
            String::from_utf8(output.unwrap().stdout)
                .unwrap()
                .trim()
                .to_owned()
        };
        let facts = HostFacts::read(Path::new("/"));
        assert_eq!(facts.machine, output("uname", &["-m"]));
        if cfg!(target_os = "macos") {
            assert_eq!(facts.os, "macOS");
            assert_eq!(facts.os_version, output("sw_vers", &["-productVersion"]));
            assert_eq!(facts.device_model, output("sysctl", &["-n", "hw.model"]));
        } else {
            assert_eq!(facts.os, "linux");
            assert_eq!(facts.os_version, output("uname", &["-r"]));
        }
    }
}
