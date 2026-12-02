#!/usr/bin/env bash
set -eo pipefail

# Pinned fallback if the GitHub API lookup fails (rate limit, outage).
FALLBACK_VER="v0.10.0"

# Authenticated when GITHUB_TOKEN is available: anonymous API calls from shared
# runner IPs are frequently rate-limited.
gh_api() {
  if [ -n "$GITHUB_TOKEN" ]; then
    curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" "$1"
  else
    curl -fsSL "$1"
  fi
}

# $1=variant
# $2=install_dir
# $3=exe
install_from_gh() {
  local ver
  ver=$(gh_api 'https://api.github.com/repos/mozilla/sccache/releases/latest' | jq -r .name 2>/dev/null || true)
  case "$ver" in ''|null) ver="$FALLBACK_VER" ;; esac

  local url="https://github.com/mozilla/sccache/releases/download/${ver}/sccache-${ver}-$1.tar.gz"
  local dest="$2/$3"
  local tmp
  tmp=$(mktemp)

  # Download to a temp file first: never leave an empty/invalid binary at $dest.
  if ! curl -fsSL --retry 3 "$url" -o "$tmp.tgz" || ! tar xzf "$tmp.tgz" -O --wildcards "*/$3" > "$tmp"; then
    echo "::error::could not download/extract sccache from $url"
    rm -f "$tmp" "$tmp.tgz"
    return 1
  fi
  rm -f "$tmp.tgz"

  mkdir -p "$2"
  mv -f "$tmp" "$dest"
  chmod +x "$dest"

  # A broken binary on PATH breaks every rustc call (RUSTC_WRAPPER), so verify it.
  if ! "$dest" --version; then
    echo "::error::sccache binary at $dest is not runnable"
    rm -f "$dest"
    return 1
  fi
}

if [ "$RUNNER_OS" = "macOS" ]; then
  brew install sccache
elif [ "$RUNNER_OS" = "Linux" ]; then
  install_from_gh x86_64-unknown-linux-musl /usr/local/bin sccache
elif [ "$RUNNER_OS" = "Windows" ]; then
  install_from_gh x86_64-pc-windows-msvc "$USERPROFILE/.cargo/bin" sccache.exe
fi
