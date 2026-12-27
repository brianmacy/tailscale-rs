# Device posture

What this client tells control of the device, and how [posture rules][docs] can use it. Every value is read from the
system or said by the application. A value that isn't known is left out, and a rule that asks for it doesn't match.

| Posture attribute | Field | Value |
|---|---|---|
| `node:os` | `OS` | `macOS`, `iOS`, `linux`, `windows` and so on, as Go's client |
| `node:osVersion` | `OSVersion` | macOS: the product version (`kern.osproductversion`), such as `15.6.1`. Linux: the kernel's release, such as `6.12.48-amd64`. Not known on Windows and FreeBSD |
| `node:tsVersion` | `IPNVersion` | The application's name and version, such as `example-1.4.0`; without them this library's, such as `tailscale-rs-0.8.0+brianmacy.36` |
| `node:tsReleaseTrack` | none | Control's own conclusion, see below |
| `node:tsAutoUpdate` | `AllowsUpdate` | `AppInfo::allows_update`: whether the application installs its updates by itself |
| `node:tsStateEncrypted` | `StateEncrypted` | `AppInfo::state_encrypted`: whether the node's keys are stored encrypted |

`Distro`, `DistroVersion` and `DistroCodeName` (from `/etc/os-release`, and `/etc/debian_version` on Debian), `Machine`,
`DeviceModel`, `Package` and `App` are sent too. Which attribute shows which field is control's choice; the table has
what the names and Tailscale's documentation say.

## Version and release track

The version is the application's own, or this library's. It isn't one of Tailscale's, and doesn't pretend to be: the name
in front says whose it is (`Config::format_version`). A bare `0.8.0` did not, and the admin console marked such a device
as one without Tailscale's security updates.

**Don't rely on a rule such as `node:tsVersion >= '1.80'` for these devices.** It says nothing about them, and how control
compares a version that begins with a name isn't published: it may count as newer than any number, as it does in Go's
`util/cmpver`, and then the rule lets the device in. To admit or to keep out these devices, write a rule that names their
versions, such as `node:tsVersion IN ['example-1.4.0']`.

How control gets `tsVersion` and `tsReleaseTrack` from `IPNVersion` is not in Tailscale's published source. Go's client
calls a version with an even second number stable and one with an odd one unstable (`versionToTrack` in
`clientupdate/clientupdate.go`). Whether it finds a track for a version with a
name in front isn't known. Read a device's attributes before you rely on that.

## State encryption

`Some(true)` is for an application that keeps the node's keys in the Keychain, or sealed by a TPM. The key file of
`Config::default_with_key_file` is plain text, readable by its owner only: `Some(false)`. An encrypted disk doesn't count,
as Go's client doesn't count it either.

An application gets there by keeping `PersistState` itself: on macOS as an item in the data protection Keychain, on Linux
encrypted with a key that a TPM has sealed.

## When control hears of it

With each registration and map request, and at once when `Device::set_app_info` changes something. On Linux also when
an upgrade replaces `os-release` or `debian_version`. A new kernel or a new macOS needs a restart, and so a new
registration.

## Updates started from the admin console

Control may offer an admin to update a device that has `AllowsUpdate` set. This client can't do that, and answers "not
supported". The application's own updater is the only one.

## Checking a device

1. Create an access token with read access to devices.
2. Find the device's `id` in `GET https://api.tailscale.com/api/v2/tailnet/-/devices`.
3. Read its attributes: `GET https://api.tailscale.com/api/v2/device/{id}/attributes`.
4. Compare: `sw_vers -productVersion` on macOS, `uname -r` on Linux, and the application's own settings.
5. Turn the application's automatic updates off and on. `node:tsAutoUpdate` follows.

[docs]: https://tailscale.com/docs/features/device-posture/postures-and-attributes
