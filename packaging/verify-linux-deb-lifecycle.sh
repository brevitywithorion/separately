#!/usr/bin/env bash
# Exercise the real v0.3.1 .deb without touching the host dpkg database.
set -euo pipefail
export LC_ALL=C
umask 077

if [[ $# != 7 ]]; then
  echo 'usage: verify-linux-deb-lifecycle.sh <version> <source-sha> <archive.deb> <archive-sha256> <release-binary> <canary> <receipt.json>' >&2
  exit 2
fi
version=$1
source_commit=$2
archive="$(realpath -- "$3")"
expected_archive_sha=$4
binary="$(realpath -- "$5")"
canary="$(realpath -- "$6")"
receipt=$7
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $source_commit =~ ^[0-9a-f]{40}$ &&
   $expected_archive_sha =~ ^[0-9a-f]{64}$ &&
   "$(git rev-parse HEAD)" == "$source_commit" && -f $archive && -x $binary && -x $canary ]]
[[ ! -e $receipt && ! -L $receipt && -d $(dirname -- "$receipt") ]]

ownership_mode=${SEPARATELY_DEB_OWNERSHIP_MODE:-user_namespace}
case "$ownership_mode" in
  user_namespace)
    installer=(unshare --user --map-root-user --)
    scratch="$(mktemp -d)"
    ;;
  hosted_alternate_root)
    # Some Ubuntu runners disallow unprivileged namespaces. Only a disposable
    # hosted runner may use sudo, and only against this fresh private root.
    [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_OS:-} == Linux && -d ${RUNNER_TEMP:-} ]]
    installer=(sudo -n --)
    scratch="$(mktemp -d --tmpdir="$RUNNER_TEMP" separately-deb-lifecycle.XXXXXXXX)"
    ;;
  *) exit 2 ;;
esac
verified=false
archive_sha=
binary_sha=
dependency_evidence=
stages=()
finish() {
  local code=$? temp joined=
  trap - EXIT
  set +e
  if [[ $ownership_mode == hosted_alternate_root && -d $scratch/dpkg-root ]]; then
    if ! sudo -n -- rm -rf -- "$scratch/dpkg-root"; then code=1; fi
  fi
  if ! rm -rf -- "$scratch"; then code=1; fi
  if (( code != 0 )); then verified=false; fi
  temp="$(mktemp -- "$(dirname -- "$receipt")/.linux-deb-receipt.XXXXXX")"
  if (( ${#stages[@]} )); then
    printf -v joined '"%s",' "${stages[@]}"
    joined=${joined%,}
  fi
  printf '{"schema":1,"sourceCommit":"%s","version":"%s","archiveSha256":"%s","binarySha256":"%s","dependencyEvidence":"%s","ownershipMode":"%s","verified":%s,"completed":[%s]}\n' \
    "$source_commit" "$version" "$archive_sha" "$binary_sha" "$dependency_evidence" "$ownership_mode" "$verified" "$joined" > "$temp"
  # Install a new receipt only; never overwrite anyone else's file.
  if ! ln -- "$temp" "$receipt"; then code=1; fi
  rm -f -- "$temp"
  exit "$code"
}
trap finish EXIT

file_sha() { sha256sum -- "$1" | cut -d' ' -f1; }
archive_sha="$(file_sha "$archive")"
binary_sha="$(file_sha "$binary")"
if [[ $archive_sha != "$expected_archive_sha" ]]; then
  echo 'Linux .deb checksum did not match the expected archive' >&2
  exit 3
fi
[[ "$(dpkg-deb -f "$archive" Package)" == separately &&
   "$(dpkg-deb -f "$archive" Version)" == "$version" &&
   "$(dpkg-deb -f "$archive" Architecture)" == amd64 &&
   "$("$binary" --version)" == "separately $version" ]]
# This passive archive may be used in an unprivileged alternate root. Reject
# maintainer scripts, triggers, and unexpected payload entries before dpkg.
dpkg-deb --ctrl-tarfile "$archive" | tar -tf - | sed '/\/$/d' | sort > "$scratch/control-files"
printf '%s\n' ./control | diff - "$scratch/control-files"
dpkg-deb --fsys-tarfile "$archive" | tar -tf - | sed '/\/$/d' | sort > "$scratch/payload-files"
printf '%s\n' ./usr/bin/separately ./usr/share/doc/separately/README.md ./usr/share/doc/separately/copyright | diff - "$scratch/payload-files"
stages+=(verified_archive)

root="$scratch/dpkg-root"
admindir="$root/var/lib/dpkg"
installed="$root/usr/bin/separately"
export HOME="$scratch/home" XDG_CONFIG_HOME="$scratch/config" XDG_DATA_HOME="$scratch/xdg"
export XDG_CACHE_HOME="$scratch/cache" SEPARATELY_HOME="$scratch/store"
export SEPARATELY_RECIPES_DIR="$scratch/recipes"
mkdir -p "$admindir"/{info,updates} "$HOME" "$SEPARATELY_RECIPES_DIR"
unset DPKG_ROOT DPKG_ADMINDIR DPKG_FORCE
# dpkg checks real versions through a disposable database containing only
# the host runtime dependencies of this ELF. Do not force dependencies.
deps=(libc6:amd64)
if [[ "$(dpkg-deb -f "$archive" Depends)" == *libgcc-s1* ]]; then
  deps+=(libgcc-s1:amd64)
fi
if [[ -z ${SEPARATELY_DEB_RUNTIME_ARCHIVES:-} ]]; then
  for dependency in "${deps[@]}"; do
    [[ "$(dpkg-query -W -f='${Status}' "$dependency")" == 'install ok installed' ]]
    dpkg-query -W -f='Package: ${Package}\nStatus: ${Status}\nVersion: ${Version}\nArchitecture: ${Architecture}\nDescription: native runtime dependency\nMaintainer: Debian\n\n' \
      "$dependency" >> "$admindir/status"
  done
  dependency_evidence=host_dpkg_status
else
  # Stripped local Debian images can omit the dpkg database. Accept their
  # published runtime .deb metadata only if its ELF is byte-identical to the
  # library actually selected by this release binary's native loader.
  ldd "$binary" > "$scratch/loaded-libraries"
  for dependency in "${deps[@]}"; do
    package=${dependency%:*}
    runtime_deb="$SEPARATELY_DEB_RUNTIME_ARCHIVES/$package.deb"
    case "$package" in
      libc6) library=libc.so.6 ;;
      libgcc-s1) library=libgcc_s.so.1 ;;
      *) exit 2 ;;
    esac
    [[ "$(dpkg-deb -f "$runtime_deb" Package)" == "$package" &&
       "$(dpkg-deb -f "$runtime_deb" Architecture)" == amd64 ]]
    dep_version="$(dpkg-deb -f "$runtime_deb" Version)"
    loaded="$(awk -v library="$library" '$1 == library && $2 == "=>" {print $3}' "$scratch/loaded-libraries")"
    runtime_root="$scratch/runtime-$package"
    mkdir "$runtime_root"
    dpkg-deb -x "$runtime_deb" "$runtime_root"
    mapfile -t shipped < <(find "$runtime_root" -type f -name "$library")
    [[ "$dep_version" =~ ^[0-9A-Za-z.+:~-]+$ && -f $loaded && ${#shipped[@]} == 1 ]]
    cmp -- "$loaded" "${shipped[0]}"
    printf 'Package: %s\nStatus: install ok installed\nVersion: %s\nArchitecture: amd64\nDescription: exact loaded runtime verified\nMaintainer: Debian\n\n' \
      "$package" "$dep_version" >> "$admindir/status"
  done
  dependency_evidence=byte_matched_runtime_packages
fi
for dependency in "${deps[@]}"; do
  touch "$admindir/info/${dependency%:*}.list"
done
db() { "${installer[@]}" dpkg --root="$root" --admindir="$admindir" --log="$scratch/dpkg.log" "$@"; }
installed_version() { "${installer[@]}" dpkg-query --admindir="$admindir" -W -f='${Status} ${Version}' separately; }
install_exact() {
  db --install "$archive"
  [[ "$(installed_version)" == "install ok installed $version" &&
     "$(file_sha "$installed")" == "$binary_sha" &&
     "$("${installer[@]}" stat -c '%u:%g:%a' -- "$installed")" == 0:0:755 &&
     "$("$installed" --version)" == "separately $version" ]]
}
purge_exact() {
  db --purge separately
  [[ ! -e $installed ]]
  if installed_version > /dev/null 2>&1; then
    echo 'dpkg still lists Separately after purge' >&2
    return 1
  fi
}
cat > "$SEPARATELY_RECIPES_DIR/cursor.yaml" <<EOF_RECIPE
schema: 1
id: cursor
name: Cursor native package canary
status: untested
oauth_mode: none
detect:
  linux: [$canary]
executables:
  linux: [$canary]
args: [--user-data-dir={profile_dir}]
verification:
  tier: untested
  verified_os: []
  last_verified: null
EOF_RECIPE

install_exact
stages+=(installed_exact_binary)
for profile in alpha beta; do
  "$installed" add cursor "$profile"
  data="$SEPARATELY_HOME/profiles/cursor/$profile/data"
  printf '{"fixture":"%s"}\n' "$profile" > "$data/settings.json"
  CANARY_HOLD_MS=0 CANARY_TOKEN="first-$profile" "$installed" run cursor "$profile"
  grep -Fx -- "first-$profile" "$data/token.txt"
  cp -- "$data/settings.json" "$scratch/settings-$profile"
  cp -- "$SEPARATELY_HOME/profiles/cursor/$profile/linux-menu.path" "$scratch/launcher-path-$profile"
  cp -- "$(cat -- "$scratch/launcher-path-$profile")" "$scratch/launcher-$profile"
done
stages+=(ran_two_distinct_profiles)
cp -- "$SEPARATELY_HOME/profiles.json" "$scratch/catalog"

native_reopen() {
  local profile=$1 phase=$2 home entry data expected
  home="$SEPARATELY_HOME/profiles/cursor/$profile"
  data="$home/data"
  expected="$phase-$profile"
  entry="$(cat -- "$home/linux-menu.path")"
  [[ "$(dirname -- "$entry")" == "$XDG_DATA_HOME/applications" ]]
  grep -Fx -- "TryExec=$installed" "$entry"
  CANARY_HOLD_MS=0 CANARY_TOKEN="$expected" gio launch "$entry"
  for _ in {1..150}; do
    if grep -qFx -- "$expected" "$data/token.txt" && [[ ! -e $data/lock && ! -e $home/lock ]]; then
      cmp -- "$scratch/settings-$profile" "$data/settings.json"
      return
    fi
    sleep 0.05
  done
  printf 'native launcher never reopened %s from %s\n' "$profile" "$phase" >&2
  return 1
}
profiles_preserved() {
  cmp -- "$scratch/catalog" "$SEPARATELY_HOME/profiles.json"
  local profile phase=$1 home path
  for profile in alpha beta; do
    home="$SEPARATELY_HOME/profiles/cursor/$profile"
    cmp -- "$scratch/settings-$profile" "$home/data/settings.json"
    grep -qFx -- "$phase-$profile" "$home/data/token.txt"
    cmp -- "$scratch/launcher-path-$profile" "$home/linux-menu.path"
    path="$(cat -- "$home/linux-menu.path")"
    cmp -- "$scratch/launcher-$profile" "$path"
  done
}

native_reopen alpha menu
native_reopen beta menu
stages+=(reopened_both_native_launchers)
purge_exact
profiles_preserved menu
stages+=(uninstalled_and_preserved_both)
install_exact
native_reopen alpha reinstalled
native_reopen beta reinstalled
stages+=(reinstalled_and_reopened_both)
purge_exact
profiles_preserved reinstalled
stages+=(final_purge_preserved_both)
verified=true
echo 'PASS: exact Linux .deb install, native two-profile reopen, uninstall and reinstall preserve both profiles'
