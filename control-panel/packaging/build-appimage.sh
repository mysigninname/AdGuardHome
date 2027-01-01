#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
PANEL="$ROOT/control-panel"
BUILD="$(mktemp -d "${TMPDIR:-/tmp}/dns-control-appimage.XXXXXXXX")"
APPDIR="$BUILD/DNSControlPanel.AppDir"
DIST="${DIST_DIR:-$ROOT/dist}"
VERSION="${PROJECT_VERSION:-}"
if [ -z "$VERSION" ]; then
    VERSION="$(sed -n 's/^project([^)]* VERSION \([^ )]*\).*/\1/p' "$PANEL/CMakeLists.txt" | head -n 1)"
fi
if [ -z "$VERSION" ]; then
    VERSION="unknown"
fi

SHARUN="${SHARUN:-}"
APPIMAGETOOL="${APPIMAGETOOL:-}"

case "$(uname -m)" in
    x86_64|aarch64) ;;
    *)
        echo "Unsupported packaging architecture: $(uname -m)" >&2
        exit 2
        ;;
esac

if [ -z "$SHARUN" ]; then
    for candidate in /usr/local/bin/sharun /usr/bin/sharun "$ROOT/build/tools/sharun"; do
        if [ -x "$candidate" ]; then
            SHARUN="$candidate"
            break
        fi
    done
fi
if [ -z "$SHARUN" ]; then
    echo "Sharun not found. Set SHARUN=/path/to/sharun." >&2
    exit 2
fi

mkdir -p "$APPDIR/usr" "$DIST"

set -- -S "$PANEL" -B "$BUILD/cmake" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/usr
if [ -n "${OPENGL_glx_LIBRARY:-}" ]; then
    set -- "$@" "-DOPENGL_glx_LIBRARY=$OPENGL_glx_LIBRARY"
fi
if [ -n "${OPENGL_gl_LIBRARY:-}" ]; then
    set -- "$@" "-DOPENGL_gl_LIBRARY=$OPENGL_gl_LIBRARY"
fi
cmake "$@"
cmake --build "$BUILD/cmake" -j2
DESTDIR="$APPDIR" cmake --install "$BUILD/cmake"

MINISIGN="${MINISIGN:-$(command -v minisign || true)}"
if [ -z "$MINISIGN" ] || [ ! -x "$MINISIGN" ]; then
    echo "Minisign not found. Set MINISIGN=/path/to/minisign to bundle the release verifier." >&2
    exit 2
fi
cp "$MINISIGN" "$APPDIR/usr/bin/minisign"
"$SHARUN" lib4bin --with-sharun --hard-links --with-hooks --strip \
    --dst-dir "$APPDIR" \
    "$APPDIR/usr/bin/dns-control-panel" \
    "$APPDIR/usr/bin/dns-archive-inspector" \
    "$APPDIR/usr/bin/dns-config-sandbox" \
    "$APPDIR/usr/libexec/dns-control-helper" \
    "$APPDIR/usr/bin/minisign"

mkdir -p "$APPDIR/usr/plugins/platforms" "$APPDIR/usr/share/applications" "$APPDIR/usr/share/icons/hicolor/256x256/apps"
PLUGIN_ROOTS="${QT_PLUGIN_ROOTS:-}"
for candidate in \
    "${CMAKE_PREFIX_PATH:-}/lib/x86_64-linux-gnu/qt6/plugins" \
    "${CMAKE_PREFIX_PATH:-}/usr/lib/x86_64-linux-gnu/qt6/plugins" \
    "/usr/lib/x86_64-linux-gnu/qt6/plugins"; do
    if [ -d "$candidate" ]; then
        for plugin_dir in platforms xcbglintegrations imageformats tls \
                          wayland-decoration-client wayland-graphics-integration-client \
                          wayland-shell-integration; do
            if [ -d "$candidate/$plugin_dir" ]; then
                mkdir -p "$APPDIR/usr/plugins/$plugin_dir"
                cp -a "$candidate/$plugin_dir/." "$APPDIR/usr/plugins/$plugin_dir/"
            fi
        done
    fi
done

set --
for plugin_dir in platforms xcbglintegrations imageformats tls wayland-decoration-client \
                  wayland-graphics-integration-client wayland-shell-integration; do
    for plugin in "$APPDIR/usr/plugins/$plugin_dir/"*.so; do
        if [ -f "$plugin" ]; then
            set -- "$@" "$plugin"
        fi
    done
done
if [ "$#" -gt 0 ]; then
    "$SHARUN" lib4bin --libs-only --with-hooks --dst-dir "$APPDIR" "$@"
fi

# Qt loads OpenSSL dynamically, so Sharun cannot discover libssl from the TLS plugin.
SSL_DIR="${OPENSSL_RUNTIME_DIR:-}"
if [ -z "$SSL_DIR" ]; then
    SSL_PATH="$("${CXX:-c++}" -print-file-name=libssl.so.3)"
    SSL_DIR="$(dirname -- "$SSL_PATH")"
fi
if [ ! -f "$SSL_DIR/libssl.so.3" ] || [ ! -f "$SSL_DIR/libcrypto.so.3" ]; then
    echo "OpenSSL 3 runtime pair not found. Set OPENSSL_RUNTIME_DIR to its library directory." >&2
    exit 2
fi
if [ -f "$APPDIR/shared/lib/libcrypto.so.3" ] \
    && ! cmp -s "$SSL_DIR/libcrypto.so.3" "$APPDIR/shared/lib/libcrypto.so.3"; then
    echo "OpenSSL runtime does not match the bundled libcrypto. Set OPENSSL_RUNTIME_DIR to the matching library directory." >&2
    exit 2
fi
cp -L "$SSL_DIR/libssl.so.3" "$APPDIR/shared/lib/libssl.so.3"
if [ ! -f "$APPDIR/shared/lib/libcrypto.so.3" ]; then
    cp -L "$SSL_DIR/libcrypto.so.3" "$APPDIR/shared/lib/libcrypto.so.3"
fi

# Host EGL drivers and the Wayland client ABI must come from the same system.
find "$APPDIR/shared/lib" \( -type f -o -type l \) \
    \( -name 'libwayland-client.so*' -o -name 'libwayland-cursor.so*' \
       -o -name 'libwayland-egl.so*' \) -delete

sed "s/@VERSION@/$VERSION/g" "$PANEL/packaging/dns-control-panel.desktop" \
    > "$APPDIR/dns-control-panel.desktop"
sed "s/@VERSION@/$VERSION/g" "$PANEL/packaging/dns-control-panel.desktop" \
    > "$APPDIR/usr/share/applications/dns-control-panel.desktop"
cp "$PANEL/packaging/dns-control-panel.svg" "$APPDIR/dns-control-panel.svg"
cp "$PANEL/packaging/dns-control-panel.svg" "$APPDIR/usr/share/icons/hicolor/256x256/apps/dns-control-panel.svg"
if [ -f "$PANEL/packaging/dns-control-panel.png" ]; then
    cp "$PANEL/packaging/dns-control-panel.png" "$APPDIR/dns-control-panel.png"
    cp "$APPDIR/dns-control-panel.png" \
        "$APPDIR/usr/share/icons/hicolor/256x256/apps/dns-control-panel.png"
elif command -v rsvg-convert >/dev/null 2>&1; then
    rsvg-convert -w 256 -h 256 "$PANEL/packaging/dns-control-panel.svg" \
        -o "$APPDIR/dns-control-panel.png"
    cp "$APPDIR/dns-control-panel.png" \
        "$APPDIR/usr/share/icons/hicolor/256x256/apps/dns-control-panel.png"
else
    echo "rsvg-convert not found; appimagetool requires a top-level PNG icon." >&2
    exit 2
fi
sed "s/@VERSION@/$VERSION/g" "$PANEL/packaging/AppRun" > "$APPDIR/AppRun"
chmod 0755 "$APPDIR/AppRun"

if [ -z "$APPIMAGETOOL" ]; then
    for candidate in /usr/local/bin/appimagetool /usr/bin/appimagetool "$ROOT/build/tools/appimagetool"; do
        if [ -x "$candidate" ]; then
            APPIMAGETOOL="$candidate"
            break
        fi
    done
fi
if [ -z "$APPIMAGETOOL" ]; then
    echo "appimagetool not found. Set APPIMAGETOOL=/path/to/appimagetool." >&2
    exit 2
fi

ARCH="$(uname -m)"
RUNTIME_FILE="${RUNTIME_FILE:-}"
if [ -z "$RUNTIME_FILE" ]; then
    for candidate in /usr/local/lib/appimage/runtime-x86_64 /usr/lib/appimage/runtime-x86_64 \
                     "$ROOT/build/tools/runtime-x86_64"; do
        if [ -x "$candidate" ]; then
            RUNTIME_FILE="$candidate"
            break
        fi
    done
fi
if [ -n "$RUNTIME_FILE" ]; then
    "$APPIMAGETOOL" --runtime-file "$RUNTIME_FILE" "$APPDIR" \
        "$DIST/DNS-Control-Panel-$VERSION-$(uname -m).AppImage"
else
    "$APPIMAGETOOL" "$APPDIR" \
        "$DIST/DNS-Control-Panel-$VERSION-$(uname -m).AppImage"
fi
