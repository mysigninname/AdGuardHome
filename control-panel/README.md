# DNS Control Panel (early preview)

> **Warning:** This preview is incomplete and is for disposable test systems
> only. Do not use it to manage services on a production system. The privileged
> installer cannot detect every existing installation or roll back failures.
> Service-manager state and configuration ownership are not fully verified.
> Integration changes have not been verified against
> a real AdGuard Home instance and may disrupt DNS. Back up the entire test
> system before trying system-changing actions.

This is a separate Qt 6 desktop application; it does not run either DNS server.
It can display service status and request authorization to start, stop, or
restart existing services through systemd, SysVinit, or OpenRC. The non-systemd
backends are experimental and have not yet been tested on those systems. It can
also open and explicitly check a configurable AdGuard Home web interface and
inspect local release archives, and check TCP and UDP DNS port availability.
These operations do not require internet access when the interface is local.
An optional online check displays the latest stable release from each project's
official GitHub releases API and can show its release notes as plain text.
These notes do not constitute a complete configuration compatibility history.
A separate offline check can run a selected
dnscrypt-proxy executable against a configuration without applying it.
An offline text editor can create a separate dnscrypt-proxy configuration draft.
An optional integration card checks a loopback-only
AdGuard Home -> dnscrypt-proxy endpoint and can apply or restore upstreams
through the AdGuard Home API after explicit confirmation.

This is **not yet a complete control panel**. Safe updates and reinstalls, version-aware dnscrypt-proxy
settings editing, live resolver-schema discovery, and real cross-distribution
testing remain incomplete. Installation and configuration actions require
explicit confirmation and never change system DNS or firewall settings silently.

## Navigating the panel

The Start here tab contains service-manager selection and DNS port checks.
AdGuard Home and dnscrypt-proxy each have their own management, archive, and
release controls; the Integration tab is optional. All tabs remain accessible
in any order. Tips and guidance buttons open additional explanations. Appearance
settings are in the top menu. **Help** provides offline guidance and an About
dialog. Under **Settings**, enable **Close to system tray** to keep the panel
running when its window is closed. Use the tray icon's menu to show the panel,
open the AdGuard Home web interface, or quit. If no system tray is available,
the panel warns and closes instead. Tray support depends on the desktop
environment, including its Wayland tray integration. Quitting the panel does
not stop either service. The AdGuard Home tab shows a clickable web interface
URL; right-click it to copy it. The tray menu also displays and can copy that
configured URL. Invalid addresses cannot be opened or copied. **Settings >
System tray icon** selects either the original icon or a white icon with a
transparent background; the setting does not change the window icon. The
white icon is intended for darker tray backgrounds.

The web address is not detected automatically. After initial AdGuard Home setup,
enter the browser address in **AdGuard Home > AdGuard Home web interface** and
select **Save address**. Browser fragments such as `#/dashboard` are supported;
connection checks omit the fragment. Credentials and query strings are rejected.

Each service card has a service indicator: flashing green for running, static
red for stopped, failed, or not installed, and grey for unknown status or a
status check in progress. Text labels identify the state without relying on colour.

On the AdGuard Home and dnscrypt-proxy tabs, each installation section has
**Offline Install** and **Online Install** sub-tabs. Choose either path,
follow its review steps, and confirm installation separately.
Existing installations cannot be updated or replaced by this preview.

Automatic detection checks the active init system and its manager. On SysVinit,
if the running PID 1 executable cannot be read, the panel may infer SysVinit
from PID 1's name, `/etc/inittab`, and the installed `/sbin/init` binary. This
is labelled as inferred: confirm the active manager before changing services.
If a service script is missing, verify the manager and install that service if
needed. The panel does not create service scripts until installation is
explicitly confirmed. SysV log viewing checks the service's optional log file
and matching entries in readable system logs; logging destinations vary by
system and permissions.

## Checking DNS ports

Enter the numeric IP address and port each service is intended to listen on.
The check temporarily binds TCP and UDP sockets without listening or changing
configuration. If the port is in use, another DNS server or local resolver may
already be using it. Choose another address or port, or stop the conflicting
service if appropriate. Permission errors and other failures are reported as
unknown, not as available.
If permission prevents an unprivileged bind, **Check with authorization**
asks for permission to repeat the bind with the privileged helper. It opens no
listener and changes no configuration. Cancellation, missing authorization
tools, or a failed check leave the result unknown. Once a check needs
authorization, repeat it using **Check again with authorization**; the
unprivileged button is disabled for that address and port. Changing either
input resets the check.
Authorization failures distinguish a dismissed prompt, execution failure,
timeout, and invalid helper output. The AppImage automatically restarts using
extract-and-run because mounted AppImages may be inaccessible across the
authorization boundary. Extraction requires free temporary disk space and a
temporary filesystem that permits execution. This may not resolve every
authorization failure; never run the GUI as root.

Checks are specific to one address family and run in the control panel's
network namespace. IPv6 checks use IPv6-only sockets; also check IPv4 if the
intended listener is dual-stack. A successful result is only a snapshot, not a
reservation: another process can take the port immediately afterward. This
preview cannot guarantee that port checks remain valid when services change.

## Clearing DNS caches

The AdGuard Home and dnscrypt-proxy pages each offer **Clear DNS cache**;
the same actions are available from the system tray menu. AdGuard Home's
action sends a request to `/control/cache_clear` at the configured web
interface address and reports whether the API confirmed it. If needed, enter
your AdGuard Home credentials; they are not saved. Credentials are only sent
over HTTPS or to a numeric loopback address such as `127.0.0.1`, and redirects
are not followed.

The dnscrypt-proxy action clears its in-memory DNS cache by restarting the
running service, after confirmation and authorization. This can temporarily
interrupt DNS. Neither action clears the other service's cache or deletes
dnscrypt-proxy resolver list files. A successful restart request does not
guarantee the service is running; check the service indicator.

## Checking releases

Choose an installed executable to check its reported version offline. After
confirmation, the application runs that file as your user with `--version`;
only choose a file you trust. The selected file may not be the one used by the
running service. Output is discarded except for a recognized version string.

The online check contacts GitHub only when explicitly requested and shows the
latest stable release tag. Simple three-component stable versions are compared
with the selected executable's reported version, with a warning that the
service may use another executable. Pre-release or other nonstandard versions
are not compared. The preview does not automatically identify the service
executable.
A release tag from the API does not verify an artifact. Offline management and
archive inspection do not depend on this check. Redirects are not followed;
connection, rate-limit, and unrecognized-response failures are reported without
changing local services.

Each product's release section links to its official GitHub releases page and
shows the expected Linux `.tar.gz` filename pattern. Alternatively, request an
online release check and explicitly confirm downloading the selected
architecture-specific archive and required verification files. Installation
requires another confirmation; existing installations are not updated by this
preview.
The panel displays the detected system CPU architecture and automatically
selects the exact matching archive for x86-64, arm64, or i386. If the
architecture is unsupported or the release has no unique matching archive,
automatic download is unavailable; no substitute is silently selected.
32-bit ARM variants require additional compatibility information and are not
selected automatically. A CPU type match alone does not guarantee a binary
will run on the system.

After a verified dnscrypt-proxy download, the panel extracts its executable
into a private version-labelled folder under `~/dns-control-downloads/`.
It also saves a read-only `example-dnscrypt-proxy.toml` alongside the executable.
The archive and signature remain alongside them. Each download gets a separate
folder; existing releases are not replaced. The executable chooser starts in
that directory. Extraction does not install or start the service; errors are
shown and the verified archive remains available.

## Checking dnscrypt-proxy configuration

Select a trusted installed dnscrypt-proxy executable and a readable
configuration file. After confirmation, the panel runs that version with
`-config` and `-check`, without changing the service. It requires Bubblewrap
at `/usr/bin/bwrap`, working unprivileged user namespaces, Linux seccomp, and
the accompanying `dns-config-sandbox` executable. The check fails closed if
isolation cannot be established. It uses read-only host filesystem mounts,
an isolated network namespace, and a seccomp filter that blocks creation and
use of network sockets. The helper is not privileged. Select only a trusted
executable: this is not a general-purpose sandbox for untrusted programs.

The selected version decides what it validates. A successful result does not
prove that every setting is recognized, that DNS works, or that the file is
the one used by the service. The file may change during or after the check.
Some versions attempt to download resolver lists
or use bootstrap resolvers during `-check`; network access is blocked, so the
check can fail when caches or sources are unavailable even if the
configuration would work online. If a check fails, verify the executable,
configuration, permissions, resolver caches, and sandbox support. Program
output is discarded because it may contain sensitive configuration values;
diagnose separately with care. Nothing is applied, restarted, or saved by
this check.

The draft editor's **Check draft** checks a private temporary snapshot of the
editor contents. For a sample opened from an inspected archive, it extracts the
executable from an archive snapshot matching the inspected digest and requires
the executable's CPU type to match the host; it never falls back to another
executable. The archive's authenticity still depends on its signature
verification result. For other drafts, choose a trusted executable yourself.
Temporary files are removed when the check closes; extraction needs temporary
disk space and may fail if the temporary filesystem is mounted `noexec`.
The check does not apply the draft or guarantee that a later installed
configuration is the checked snapshot.

The draft editor also checks the configured DNS listeners, local DoH listeners,
and enabled monitoring UI listener against local TCP/UDP ports. It reports
conflicts and uncertain results without claiming which service owns a port.
Before installing dnscrypt-proxy, the privileged helper repeats these checks
against the system configuration and refuses conflicts or uncheckable listeners.
It also rejects configuration shapes not demonstrated by the active settings in
the inspected archive's sample. This conservative comparison can reject valid
settings that appear only in comments or in empty example arrays; it is not
proof that a setting or its value is valid. A separate bounded policy rejects
settings whose external inputs or listeners the panel does not handle, including
nonempty monitoring UI TLS file paths. The helper also runs the matching
archive executable against private snapshots of the system configuration and
resolver caches in an isolated offline sandbox, then checks that those inputs
have not changed. The required cache files and their `.minisig2` signatures
must already exist in `/opt/dnscrypt-proxy`, be root-owned, world-readable,
and not group- or world-writable; symlinks, hard links and access ACLs are
rejected. Missing or unsupported inputs fail the check.
The helper rechecks these inputs, the installed executable and service definition,
and recognized ports before enabling and starting the service. Checks do not
reserve ports or serialize changes made by administrators or other tools, so a
change can still occur after the final check.

## Reviewing optional local integration

The integration card allows a numeric IPv4 or IPv6 loopback address and a local
port. It checks TCP and UDP availability and sends an `example.com` A query to
the configured endpoint; the endpoint may forward this query to an upstream
resolver. These checks do not reserve ports or change configuration. The
separate apply and restore actions change AdGuard Home upstream settings.

A matching successful DNS response indicates that a responder answered at the
configured loopback address and port. It does not prove that dnscrypt-proxy is running,
that it selected an encrypted upstream, or that AdGuard Home forwards to it.
The setup review explains that the intended query path is client to AdGuard
Home to dnscrypt-proxy to the selected resolver. Stopping or removing
dnscrypt-proxy breaks the path. Do not configure an unavailable endpoint and
do not enable plaintext fallback unless the user explicitly chooses it after
reviewing the resulting behavior.

When a health check succeeds, the card can read the AdGuard Home
`/control/dns_config` API and replace `upstream_dns` with the loopback endpoint
after confirmation. It saves the previous `upstream_dns` array in a private
application-data file, refuses to overwrite a backup, and restores only when
the API address matches and the current upstreams still match the integration
endpoint. It refuses to apply if an upstream file or fallback resolvers are
configured, or if those settings cannot be determined; it does not change them.
It reads back both applied and restored upstreams, keeping the backup
if verification fails. An older preview's Qt-settings backup lacks a target
address and must be inspected privately and restored manually; it is not sent
automatically. Backups can contain sensitive resolver information.

The address check does not authenticate the server or prove that the same
instance remains at that address. Changes to upstreams between reading and
writing the API configuration can be overwritten; avoid concurrent edits. API
authentication is not implemented, so authenticated instances must be managed
through their web interface. Failed or timed-out requests may nevertheless have
changed settings; inspect the AdGuard interface before retrying. The card does not
implement plaintext fallback; checking the informational fallback option does
not enable one. Apply/restore is not authoritative until the API response is
verified and client DNS is tested.

## Service logs

Each service card provides a bounded log viewer. systemd uses `journalctl`
without elevation for the fixed service unit. OpenRC first uses `journalctl`
with the service name, then falls back to a tail of `/var/log/messages`.
SysVinit tails `/var/log/AdGuardHome.log` or `/var/log/dnscrypt-proxy.log`,
which new installations write. If a log is readable only by root, opening the
viewer requests authorization to read that fixed file. Services installed by
version 0.1.7 or earlier do not write these files; uninstall keeping
configuration and install again to enable them. Uninstall does not delete logs.
The viewer is capped at 64 KiB, and logs may contain sensitive network or
configuration information.

## Offline local installation

Each offline install section lists matching archives found in the panel's
`dns-control-download-*` folders under its home directory. For dnscrypt-proxy
it also lists versioned folders under `dns-control-downloads`; both locations
may be under an adjacent AppImage `.home` directory. **Refresh downloaded files** checks locally without
network access; **Inspect selected download** repeats verification and CPU
checks before installation. File presence alone does not establish validity or
trust. The system Downloads folder is not scanned.

The AppImage bundles Minisign for dnscrypt-proxy signature verification.
Unpackaged builds require `/usr/bin/minisign`. Online installation remains
blocked when verification fails or the verifier is unavailable.

After a successful local archive inspection and CPU match, the archive card
offers installation. Installation requires `pkexec` and the installed
`dns-control-helper`; the GUI does not run a privileged installer directly.
The helper snapshots the selected regular archive (up to 1 GiB) into an
unlinked root-owned temporary file and requires its SHA-256 digest to match the
inspected or verified download before extracting from that same snapshot. This
binds installation to the inspected bytes; it does not authenticate an
unverified archive. The helper also checks the executable's ELF header and CPU
type against the host; matching these does not guarantee runtime compatibility.
The snapshot requires temporary disk space under `/tmp`. The helper finds exactly
one executable in the tar/tar.gz and writes
only that executable to `/opt/AdGuardHome` or `/opt/dnscrypt-proxy`. It creates
a fixed systemd, SysVinit, or OpenRC service definition and enables and starts
the service. It refuses to install if the target executable, a previous
control-panel executable backup, or a same-named init script or common systemd
unit already exists. The executable and service definition are published
without replacing existing files. Updates and reinstalls are therefore blocked
until ownership-aware updates and rollback are implemented. An unsuccessful
installation can still leave files or service state behind and require manual
recovery; configuration directories and existing configuration files are not
overwritten by the installer itself.
The helper records the selected init system and hashes of the executable and
service definition in a root-owned file. For dnscrypt-proxy it records these
before enabling the service; for AdGuard Home it records them after starting.
An error can still leave files or a running service requiring manual review.

Privileged install, uninstall, start, stop, and restart requests share an
exclusive lock at `/run/dns-control-panel.lock`; a concurrent request is
refused rather than waiting. The helper requires a secure root-owned `/run`
and lock file. The lock file is left in place until the system clears `/run`;
do not remove it while an operation may be running. This does not serialize
external service-management tools or protect against an interrupted helper.

The helper requires `/opt` and the selected service directory to be root-owned
directories that are not group- or world-writable and are not symbolic links.
It refuses installation and removal when these checks fail. This check does
not establish that an existing installation belongs to the panel.

Before writing installed files, the helper checks the selected init system's
required tools and secure system directories. dnscrypt-proxy installation also
requires an existing root-owned, non-group/world-writable regular configuration
at `/opt/dnscrypt-proxy/dnscrypt-proxy.toml`. After verifying an online download,
select **Open configuration sample from download** to have the panel read
`example-dnscrypt-proxy.toml` from that archive directly into the editor.
The offline install section offers **Open configuration sample from archive**
after inspection. The archive digest is checked again before reading its sample;
no files are extracted into the system. Review and edit the sample, then choose
**Prepare initial system configuration** and
authorize its creation. This never overwrites an existing configuration and
does not install or start the service. Review all settings, including plaintext
bootstrap, fallback and listen ports, before confirming. The sample's
authenticity depends on the archive's signature verification result.
For dnscrypt-proxy, the helper performs the release-bound checks described above.
It cannot identify ownership of existing services, verify the active init
system, ensure sufficient disk space, or guarantee ports remain available.
It does not detect service aliases, alternate unit directories, differently
named services, or a running server without one of the checked files.

The panel does not currently download or install the resolver cache files.
Obtain the matching release's signed resolver lists and signatures separately
and place them in `/opt/dnscrypt-proxy` with the permissions described above
before installing. A missing cache, an unsupported configuration setting, a
failed offline check, or unavailable sandbox support blocks installation.
If inputs change after files are written but before startup, the helper attempts
to undo boot registration and remove its own executable, service definition and
ownership record; a cleanup error requires manual recovery. A failure during
registration or startup can leave boot registration and files in place; inspect
the service manager before retrying. Existing configurations can be applied
and restored using the separate workflow below.

The GUI requires confirmation and explains the destination, init system,
service, boot enablement, and 127.0.0.1:53 TCP/UDP snapshot. It makes no system
DNS or firewall change. A CPU mismatch disables installation. Unverified
archives remain clearly labeled and are never described as verified, but they
can be declined or explicitly accepted only by the user. An archive whose
signature check fails or errors cannot be installed through the archive card.
The helper does not
download files, follow archive symlinks or hardlinks, or accept arbitrary
archive entry paths or shell commands.

This is a limited local installer, not a complete package manager. It has not
been tested on real MX Linux SysVinit or OpenRC hosts and does not implement
complete rollback of failed registration or startup, or a version-aware
configuration editor.
Official project archives remain subject to their own runtime dependencies.

## Uninstall

Each service card has an explicit uninstall action. It requests authorization
to stop and disable the service, remove its fixed init definition and installed
executable, and leave configuration and data in place by default. An additional
unchecked option deletes only fixed control-panel paths:
`/opt/AdGuardHome/conf`, `/opt/AdGuardHome/data`,
`/opt/AdGuardHome/AdGuardHome.yaml`, `/opt/dnscrypt-proxy/dnscrypt-proxy.toml`,
and `/opt/dnscrypt-proxy/cache`. It does not search or delete configuration
elsewhere. The helper does not recursively follow symlinks and does not remove
other packages or system DNS/firewall settings.

The helper stops on service-manager and file-removal failures rather than
reporting success; an error can still leave a partially removed service.
Before stopping a service, it requires a root-owned ownership record from a
completed installation with the same init system, and matching root-owned
executable and service definition files. Existing installations and those from
older previews have no such record and must be managed manually. Modified
files and incomplete installations are also refused. A failure during uninstall
can leave partial changes that require manual recovery. The record does not
verify service-manager overrides or prevent concurrent administrator changes,
and does not establish ownership of configuration or data. The optional
data-deletion choice can delete pre-existing files; review them first.

The seccomp helper currently supports x86-64, x86, little-endian ARM and ARM64,
64-bit RISC-V, little-endian PowerPC64, and s390x. Other architectures fail
closed. Older kernels or systems that disable user namespaces or seccomp may
not support the check.

## Editing an offline configuration draft

The **Settings** view opens on an **Essentials** tab of commonly changed
options; those not set in the file are shown greyed out and must be added in
**Raw TOML**. On/off values have switches that change only `true` or `false`.
Each setting has a description: a short built-in one on Essentials, otherwise
the comment above it in the file.

The editor's buttons are grouped into **Open**, **Check and save** and **Update
the system** steps. **Help** (F1 for Getting started) explains the workflow,
tabs and safety notes, and hovering over a tab or workflow button shows a short
description. The listener status has a coloured bar: green when recognized
ports were available, red when one is in use and amber when unknown.

The draft editor opens a user-selected dnscrypt-proxy configuration or the
official sample for the installed version. **Open system configuration** requests authorization to read the
fixed `/opt/dnscrypt-proxy/dnscrypt-proxy.toml` into a local draft; it does not
apply edits or restart the service. **Back up opened system configuration**
creates a root-owned, mode-0600
`/opt/dnscrypt-proxy/dnscrypt-proxy.toml.control-panel.backup` if the system
file still matches what was opened. It never overwrites an existing backup.
The backup may contain secrets.

To apply or restore, use **Select and inspect archive** in the dnscrypt-proxy
archive card, then **Open configuration sample from archive**. Open the system
configuration in that same editor. **Apply system configuration** validates the reviewed draft using
the selected archive's executable and sample; the executable must match the
installed binary. The helper also enforces its supported-settings policy,
snapshots required resolver caches and signatures, and runs an isolated
offline `-check`. A digest match does not authenticate the archive or sample:
review its signature status and provenance yourself. New listeners are checked
for availability, but unchanged listener ownership is not established, and
ports are not reserved. The helper rechecks the configuration, executable and
caches immediately before the atomic replacement. Neither operation restarts
the service.

Apply creates a private backup or reuses one only if it matches the opened
configuration; an older, different backup is never overwritten. **Review and
restore backup** displays the backup before authorization, validates it the
same way, and exchanges it with the current configuration so the prior active
file becomes the backup. Both files must be root:root, mode 0600, regular
single-link files without extended attributes or ACLs; unsupported metadata is
rejected rather than changed. If another backup already exists, an
administrator must safely preserve or remove it before a further apply. If an
operation reports an uncertain outcome, inspect the live file, backup and
`.dns-control-panel-config.pending` before retrying; do not delete recovery
files without verifying their contents. Other administrators can change files
outside the panel's operation lock, so the checks cannot eliminate all races.

The Settings view groups active
TOML values by table; double-click a value to edit it without rewriting other
entries or comments. Values use TOML syntax and must retain their original
type. Commented examples, values containing `#`, and unsupported entries must
be edited in the Raw TOML view, so possible comments are not removed.
The settings view reports TOML parsing errors, but is not version-aware and
does not validate settings against a dnscrypt-proxy release.
**Compare with release example** displays the unedited example from the
linked release archive in a read-only pane beside the draft. If no archive is
linked, choose one; it is inspected before the example is read. This does not
link the selected archive to the draft for validation or establish that its
version matches. Check the archive's authenticity and version yourself.
Downloaded releases are offered in a list; other archives can still be browsed.
The example is read again from the chosen archive, so a changed saved copy
cannot silently replace the original. Downloads made before this feature do not
automatically acquire a separate example file.
**Open reference sample** instead opens a TOML file of your choice; its origin
and version are not verified. It can be a saved configuration that previously
worked, but is not automatically a backup or the original example. Use either
reference to troubleshoot or review changes; neither applies, restores or
validates the draft. The editor's **Help → Reference samples** explains both.
**Compare setting names** reports active TOML names and type differences
without showing values. It cannot compare commented examples, array contents,
setting semantics, or release history, and does not establish compatibility.
Setting names themselves may be sensitive. Search either pane for a setting or resolver source; searches wrap,
and search text is not saved. Use the sample's comments for version-specific
guidance and use **Check draft** where possible. That check has
the limitations described above.

Both panes display file contents, which may contain secrets. The panel does not
log their contents or search text. Input must be a regular UTF-8 file of at most
1 MiB without NUL bytes; final-component symbolic links are rejected. Saving
creates a new file with owner-only permissions and never overwrites an existing
path. It normalizes line endings and Unicode paragraph separators to LF, does
not preserve a UTF-8 byte-order mark, and does not apply the draft, restart a
service, or alter the original file. If the filesystem cannot provide owner-only
permissions, no contents are written. If writing fails, an incomplete or empty
file may remain at the chosen path. Unsaved edits are discarded only after
confirmation. Save drafts in a trusted directory and protect them as carefully
as the original configuration.

## Verified online downloads

The dnscrypt-proxy release card also offers **Review project changelog**. On
request it fetches the complete upstream `ChangeLog` from the master branch
and compares its text with the last snapshot explicitly marked reviewed on
this account. Both snapshots remain available side by side for manual review;
any textual change is reported, not automatically classified. The upstream
file may contain unreleased changes or omit history and is not tied to a
selected archive. It cannot prove configuration compatibility. Failed,
redirected, invalid, or oversized responses do not replace the reviewed
snapshot.

The release cards can download the recognized Linux architecture asset from
the project's latest stable GitHub release after an explicit online check.
The asset URL must use an approved GitHub host. Downloads are limited to 1 GiB
and redirects are limited to five hops. For dnscrypt-proxy, GitHub's SHA-256
asset digest is checked when supplied and the accompanying official Minisign
signature must verify. For AdGuard Home, GitHub's asset digest is checked when
supplied and the executable signature inside the archive must verify against
the pinned public key.

Verified downloads are retained in a private `dns-control-download-*` folder
under the control panel's home directory (the AppImage's adjacent `.home`
directory when in use). Their full paths are displayed after verification.
Download progress is shown for the archive and any separate signature; an
indeterminate indicator is used when the server does not report a total size.
Incomplete or unverified downloads are removed when the card is destroyed or
another download begins. Users must confirm installation.
The installer refuses to replace an executable, backup, or service definition
at its checked paths. Update an installed AdGuard Home through AdGuard Home
itself. The checks cannot detect every possible existing installation.
The verified-download action uses the same privileged installer as offline
installation. It refuses existing installations at the checked paths, so it
cannot currently update or reinstall them. For a new installation it enables
and starts the service. No system DNS or firewall setting is changed. Network access is required only for this
download; local status, archive inspection, and configuration management remain
offline.

The online version check and update download have not been tested against live
release assets from both projects and do not constitute AppImage or distribution
compatibility testing.

## Local archive inspection

Select an AdGuard Home or dnscrypt-proxy tar or tar.gz release archive. The
inspector runs locally without network requests, extraction, execution of
archive contents, or privilege elevation. It reads the archive, checks the
gzip stream when present, looks for a uniquely named executable and a supported
Linux ELF header, and shows its CPU type, the host CPU type, and the archive's
SHA-256 digest. For dnscrypt-proxy it may infer a version from the filename;
that value is not authenticated. A matching CPU type does not establish that
the program will run (for example, ARM instruction levels and runtime
dependencies are not checked).

For dnscrypt-proxy, the inspector checks an adjacent file named exactly as the
archive plus `.minisig`, using `/usr/bin/minisign` and the previous release
public key pinned from the [official installation guide][dnscrypt-verification].
This supports the legacy `.minisig` signatures, not the newer `.minisig2`
signatures. A verified result applies only to the snapshot matching the displayed
digest; installation rejects an archive whose digest has changed, and offline verification
cannot check whether the key has since been revoked. Verification creates
unlinked temporary snapshots of the archive and signature; they consume
temporary disk space until inspection finishes. If the signature or Minisign
is missing, or verification fails, the result is not verified.

For AdGuard Home, the inspector checks the `AdGuardHome.sig` file alongside the
executable inside the archive using `/usr/bin/gpgv` and a bundled public key.
Its fingerprint, `28645AC9776EC4C00BCE2AFC0FE641E7235E2EC6`, matches the
[official verification guidance][adguard-verification]. This verifies **only
the executable**, not the archive or any other files in it. Older releases
signed by another key are not supported. The check uses unlinked temporary
snapshots of the archive, executable, signature, and public key. As above, the
installation rejects an archive whose digest has changed and offline verification cannot check for
key revocation.

A calculated digest alone is not proof of origin or safety. Inspection is not
a complete validation of every possible archive or executable. It performs no
installation or system configuration changes. Archive and signature inputs
must be regular files, not symbolic links. Archives are limited to 1 GiB
compressed and expanded and 10,000 entries; signatures are limited to 64 KiB.
Concatenated gzip streams are not supported. The inspection process has a
two-minute time limit.

[dnscrypt-verification]: https://github.com/DNSCrypt/dnscrypt-proxy/wiki/Installation#verification-of-downloaded-files
[adguard-verification]: https://github.com/AdguardTeam/KnowledgeBaseDNS/blob/master/docs/adguard-home/running-securely.md#verify-releases

## Sharun AppImage packaging

The packaging script at `control-panel/packaging/build-appimage.sh` creates a
Sharun AppDir and uses `appimagetool` to create an AppImage. It supports only
`x86_64` and `aarch64` as a build request; this has not established runtime
compatibility. Sharun and appimagetool are supplied by the caller and are not
downloaded or verified by the script.

```sh
SHARUN=/path/to/sharun APPIMAGETOOL=/path/to/appimagetool \
  control-panel/packaging/build-appimage.sh
```

The resulting image is under `dist/`. The script bundles Qt libraries and
platform plugins found by Sharun/lib4bin, bundles desktop metadata, and creates
an AppRun entry point. Wayland and XWayland have not been tested in this
environment. The script does not add setuid or root behavior; normal GUI use
remains unprivileged. Real MX Linux/SysVinit and OpenRC testing is still
required.

See `control-panel/packaging/README.md` for prerequisites and limitations.

## Build and run

On Linux, install a C++17 compiler, CMake, Qt 6 development files (Qt Widgets
and Qt Network), libarchive, zlib, and toml++ 3.4+ development files, and the Qt platform
plugin for your session. Then:

```sh
cmake -S control-panel -B build/control-panel
cmake --build build/control-panel
./build/control-panel/dns-control-panel
```

The `dns-archive-inspector` and `dns-config-sandbox` executables must remain
alongside the GUI. Offline
dnscrypt-proxy signature verification additionally requires a compatible
Minisign executable at `/usr/bin/minisign`; AdGuard Home executable
verification requires `/usr/bin/gpgv`.

Installed builds also include `dns-control-helper` under `libexec`. Service
status checks are unprivileged. The helper uses fixed service names and supports
install, uninstall, start, stop, and restart requests for systemd, SysVinit,
and OpenRC. It accepts archive paths for installation. Its SysVinit backend
executes only regular-file init scripts under `/etc/init.d`; symlinks are
rejected. See the warning above before authorizing any changes.

Run the application as a regular user, not root. Service actions use
`/usr/bin/pkexec` to authorize the detected service-manager command through
polkit; a working polkit authentication agent is required. Status is checked
without elevation. The application uses fixed names: `AdGuardHome` and
`dnscrypt-proxy` (`.service` is appended for systemd). Installations using
different names are not detected. SysVinit scripts must be executable and in
`/etc/init.d`; OpenRC resolves its own service scripts.

The application selects a backend using runtime markers and PID 1's process
name, not the presence of systemd tools alone. SysVinit detection also requires
reading a recognizable signature from the PID 1 executable; normal procfs
permissions or a different build may prevent detection. If detection or tool
discovery fails, actions are disabled. If you know which service manager is
running, you can explicitly select it for the current session after confirming
the warning; the choice is not saved. A wrong choice can produce misleading
status or affect the wrong services. The SysVinit backend interprets status
codes according to LSB conventions; nonconforming scripts may report misleading
status. OpenRC nonzero status is shown as unknown because it may represent
either a stopped service or an error. Use system tools to investigate unknown
status.

Qt selects its platform plugin from the session environment. Wayland requires
the Qt Wayland plugin; XWayland requires an X11 plugin and an available X server.
System appearance uses the desktop appearance portal when available. Otherwise,
it checks `GTK_THEME`, the Xfce theme name and GTK 3 settings for a dark theme,
then falls back to Qt's startup palette. Theme-name detection is a heuristic and
may not recognize every theme; select **Appearance > Dark** or **Light** if
needed. Restart the application to pick up later system theme changes.

The application has been built and its status parser and offscreen Qt widgets
tested on Ubuntu 24.04 x86-64 using Qt 6.4.2. This does not verify actual service
control, a desktop display session, or an AppImage. Local archive inspection
was also exercised with the projects' Linux x86-64 AdGuard Home v1.0.3 and
dnscrypt-proxy 2.1.22 release archives. The dnscrypt-proxy archive signature
was verified using Minisign 0.11, and the AdGuard Home executable signature
using gpgv 2.4.4. This did not authenticate the remaining AdGuard Home archive
contents.
No other distribution, CPU
architecture, Wayland session, or XWayland session has been verified. The
SysVinit and OpenRC command selection and status handling have automated tests
with simulated commands, but have not been verified on MX Linux or a running
OpenRC system.

## Requirement: support multiple init systems

The finished control panel must support MX Linux running SysVinit as well as
systems using OpenRC and systemd. The interface must keep both services
independently manageable regardless of init system. The experimental backends also attempt installation and removal; other init
systems are not automatically supported.

Use separate systemd, SysVinit, and OpenRC service-management backends. Detect
the active service manager, not merely the presence of
its executables: for example, OpenRC may operate with SysVinit as PID 1, and
systemd tools can be installed on a machine that is not running systemd. If
detection is ambiguous or the environment cannot manage system services,
report that clearly and disable service-changing actions rather than guessing.
An explicit session-only user selection may override detection, after warning
that choosing the wrong manager is unsafe.

Each backend must:

- Install, start, stop, restart, query, update, and remove each service using
  the active system's supported service definitions and tools. Account for
  distribution-specific service names and init-script locations rather than
  assuming systemd unit names.
- Handle unsupported or unreliable status operations as unknown, not as stopped
  or running. Report command failures and offer actionable diagnostics.
- Explain and obtain confirmation for service installation, boot-time enablement,
  configuration changes, and removal. Preserve existing configuration where
  practical and provide a recovery path.
- Use an explicit, narrowly scoped authorization mechanism for privileged
  operations. Keep the GUI unprivileged, restrict privileged operations to
  approved services and actions, and do not pass arbitrary shell commands or
  untrusted executable paths to the privileged component.
- Provide logs where the host has an appropriate log source, and explain when
  logs are unavailable. Avoid exposing sensitive configuration values.

Test real install, status, lifecycle, update, removal, and recovery operations
on MX Linux with SysVinit and on a supported OpenRC distribution, including
offline use and authorization failures. Document the tested versions and
architectures; do not claim compatibility solely from backend detection.

## Recovery and privacy

The integration card can change and restore AdGuard Home upstream settings, but
its recovery has not been validated against a real instance. If the
services have been configured to depend on one another,
stopping either can interrupt DNS. Use your system's service manager and logs to
diagnose failures. Service logs may contain sensitive information; review them
before sharing. The configured web address and appearance are saved locally in
Qt settings. The connection check sends an unauthenticated request to the
configured address when requested, does not follow redirects, and does not
display the response body. Do not put credentials in the web address.
