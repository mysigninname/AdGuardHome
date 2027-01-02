# Sharun AppImage packaging

The build script does not download tools or claim compatibility. It requires:

- Linux `x86_64` or `aarch64`
- CMake, Qt 6 development files, libarchive, zlib, and toml++ 3.4+ development files
- a preinstalled Sharun executable
- a preinstalled `appimagetool`
- a preinstalled Minisign executable (or set `MINISIGN` to its path)
- Qt Wayland and X11 platform plugins available to the build environment
- matching OpenSSL 3 `libssl.so.3` and `libcrypto.so.3` runtime libraries
- `rsvg-convert` for the desktop PNG icon
- optionally, an explicit type-2 runtime via `RUNTIME_FILE`

Build from the repository root:

```sh
SHARUN=/path/to/sharun APPIMAGETOOL=/path/to/appimagetool \
  control-panel/packaging/build-appimage.sh
```

The resulting AppImage is written to
`dist/DNS-Control-Panel-<project-version>-<architecture>.AppImage`.
Set `DIST_DIR` to use another output directory. Each build creates a fresh
temporary directory under `TMPDIR` (or `/tmp`); remove that directory manually
when it is no longer needed.
The script bundles the executables and their libraries through Sharun, copies
desktop metadata, and creates an AppDir. It does not verify the Sharun or
appimagetool binary supplied by the user.
Qt loads OpenSSL dynamically, so the script includes the OpenSSL 3 runtime pair
and refuses a crypto library that differs from Sharun's bundled copy. Set
`OPENSSL_RUNTIME_DIR` if the compiler's default library directory is not the
one used for the build. Certificate validation still uses the host trust store.

At runtime, `AppRun` automatically restarts a mounted AppImage in
extract-and-run mode to help the authorization service access its helper.
This needs temporary disk space and a temporary filesystem that permits
execution. The initial AppImage mount still needs FUSE; on systems without it,
launch with `APPIMAGE_EXTRACT_AND_RUN=1`. Extract-and-run does not guarantee
authorization will work on every system.

`AppRun` preserves normal-user operation and confines Qt plugin
searches to the bundled plugins, rather than loading potentially incompatible
host plugins. Qt selects its platform according to the session; an X11/XWayland
session can use the bundled X11 plugin. It does not force root execution. The
privileged helper remains outside the AppImage system install and requires an
authorized system helper.

The AppImage uses the host's Wayland client, cursor, and EGL libraries instead
of bundling them. They must be installed for Wayland support. This lets host
graphics drivers use the matching system Wayland libraries, but compatibility
with a particular host or driver still requires testing.
