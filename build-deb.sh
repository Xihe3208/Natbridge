#!/bin/bash
set -euo pipefail

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
dist_dir=$project_dir/dist
version=$(sed -n '1p' "$project_dir/VERSION")
arch=$(dpkg-architecture -qDEB_HOST_ARCH)

case "$project_dir" in
    /opt/natbridge) ;;
    *) echo "build-deb.sh must run from /opt/natbridge" >&2; exit 1 ;;
esac
case "$version" in
    ''|*[!0-9A-Za-z.+:~-]*) echo "invalid VERSION: $version" >&2; exit 1 ;;
esac
if [ "$arch" != amd64 ]; then
    echo "this release targets amd64, found: $arch" >&2
    exit 1
fi

changelog_version=$(dpkg-parsechangelog -l "$project_dir/debian/changelog" -S Version)
if [ "$version" != "$changelog_version" ]; then
    echo "VERSION ($version) and debian/changelog ($changelog_version) differ" >&2
    exit 1
fi

mkdir -p "$dist_dir"
rm -f "$dist_dir"/natbridge_*.deb "$dist_dir/SHA256SUMS"

cd "$project_dir"
dpkg-buildpackage --build=binary --no-sign

built_deb=$project_dir/../natbridge_${version}_${arch}.deb
if [ ! -f "$built_deb" ]; then
    echo "dpkg-buildpackage did not produce $built_deb" >&2
    exit 1
fi
cp -- "$built_deb" "$dist_dir/natbridge_${version}_${arch}.deb"
(
    cd -- "$dist_dir"
    sha256sum "natbridge_${version}_${arch}.deb"
) > "$dist_dir/SHA256SUMS"
echo "Built $dist_dir/natbridge_${version}_${arch}.deb"
