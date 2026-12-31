#!/bin/bash
# Downloads Firecracker, applies the patches, and builds it for macOS.
#   build.sh            build and sign build/bin/firecracker
#   build.sh prepare    only make the source in build/firecracker
#   build.sh package    build, and make the release archive in build/
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
root=$PWD
source ./upstream.env
source_dir=$root/build/firecracker

fetch() { # <url> <sha256> <directory>
  local archive
  archive=$(mktemp "$root/build/download.XXXXXX")
  curl --fail --silent --show-error --location --retry 3 "$1" --output "$archive"
  echo "$2  $archive" | shasum -a 256 --check --quiet
  mkdir -p "$3"
  tar -xzf "$archive" -C "$3" --strip-components 1
  rm "$archive"
}

# The source is made once per version of the patches, so that changes in it are not lost.
prepare() {
  local stamp crate new
  stamp=$(cat upstream.env patches/*.patch Cargo.lock | shasum -a 256)
  if [[ -d $source_dir ]]; then
    [[ $(cat "$source_dir/.prepared") == "$stamp" ]] && return
    echo "The patches are newer than build/firecracker. Save your changes there, delete it, and try again." >&2
    exit 1
  fi
  new=$root/build/firecracker.new
  rm -rf "$new"
  mkdir -p "$new"
  fetch "https://github.com/firecracker-microvm/firecracker/archive/refs/tags/v$FIRECRACKER_VERSION.tar.gz" \
    "$FIRECRACKER_SHA256" "$new"
  fetch "https://static.crates.io/crates/vmm-sys-util/vmm-sys-util-$VMM_SYS_UTIL_VERSION.crate" \
    "$VMM_SYS_UTIL_SHA256" "$new/macos/vmm-sys-util"
  patch -d "$new/macos/vmm-sys-util" -p1 --quiet < patches/vmm-sys-util.patch
  mkdir "$new/macos/vmm-sys-util/src/macos"
  ln -s "$root"/crates/vmm-sys-util/macos/*.rs "$new/macos/vmm-sys-util/src/macos/"
  for crate in kvm-ioctls linux-libc memfd network userfaultfd; do
    ln -s "$root/crates/$crate" "$new/macos/$crate"
  done
  # A repository of its own, so that `git diff` there is the patch.
  git -C "$new" init --quiet
  printf '/macos/\n/build/\n/.prepared\n' >> "$new/.git/info/exclude"
  git -C "$new" add --all
  git -C "$new" -c user.name=build -c user.email=build@localhost -c commit.gpgsign=false \
    commit --quiet --no-verify --message "Firecracker $FIRECRACKER_VERSION"
  git -C "$new" apply "$root/patches/firecracker.patch"
  cp Cargo.lock "$new/Cargo.lock"
  echo "$stamp" > "$new/.prepared"
  mv "$new" "$source_dir"
}

build() {
  # The oldest macOS whose hypervisor has the interrupt controller that Firecracker needs.
  export MACOSX_DEPLOYMENT_TARGET=15.0
  # The binary contains source paths, for panics. Leave out where it was built.
  export RUSTFLAGS="--remap-path-prefix=$root/build/firecracker=. --remap-path-prefix=$root=. --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo"
  (cd "$source_dir" && cargo build --release --locked --package firecracker --bin firecracker)
  mkdir -p build/bin
  # A new file each time: macOS remembers the signature of a file that it has run.
  cp "$source_dir/build/cargo_target/release/firecracker" build/bin/firecracker.new
  codesign --sign - --entitlements entitlements.plist --force build/bin/firecracker.new
  mv build/bin/firecracker.new build/bin/firecracker
  build/bin/firecracker --version | head -1
}

package() {
  local name=firecracker-macos-v$RELEASE-aarch64
  rm -rf "build/$name"
  mkdir "build/$name"
  cp build/bin/firecracker LICENSE "$source_dir/NOTICE" "$source_dir/THIRD-PARTY" "build/$name/"
  cp "$source_dir/macos/vmm-sys-util/LICENSE-BSD-3-Clause" "build/$name/"
  tar -czf "build/$name.tgz" -C build "$name"
  rm -r "build/$name"
  (cd build && shasum -a 256 "$name.tgz" | tee "$name.tgz.sha256")
}

[[ $(uname -sm) == "Darwin arm64" ]] || { echo "This needs a Mac with Apple Silicon." >&2; exit 1; }
mkdir -p build
case "${1:-build}" in
  prepare) prepare ;;
  build) prepare; build ;;
  package) prepare; build; package ;;
  *) sed -n '2,5s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
