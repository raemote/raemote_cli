#!/bin/sh
# Print the Homebrew formula for a release, reading checksums.txt.
#
#   scripts/homebrew-formula.sh <version> <dir-with-checksums.txt>
#
# The release workflow feeds the result to the raemote/homebrew-tap repo
# (Formula/raemote.rb) when HOMEBREW_TAP_TOKEN is configured.
set -eu

if [ $# -ne 2 ]; then
    echo "usage: $0 <version> <dir-with-checksums.txt>" >&2
    exit 2
fi
version="$1"
dir="$2"
checksums="$dir/checksums.txt"
[ -f "$checksums" ] || { echo "missing $checksums" >&2; exit 1; }

sha() {
    awk -v name="$1.tar.gz" '$2 == name { print $1 }' "$checksums"
}

arm_mac=$(sha raemote-darwin-arm64)
intel_mac=$(sha raemote-darwin-x86_64)
arm_linux=$(sha raemote-linux-arm64)
intel_linux=$(sha raemote-linux-x86_64)
for value in "$arm_mac" "$intel_mac" "$arm_linux" "$intel_linux"; do
    [ -n "$value" ] || { echo "checksums.txt is missing a platform asset" >&2; exit 1; }
done

base="https://github.com/raemote/raemote_cli/releases/download/v$version"
cat <<EOF
class Raemote < Formula
  desc "Private, account-free access to web apps on your own machine"
  homepage "https://github.com/raemote/raemote_cli"
  version "$version"
  license "AGPL-3.0-or-later"

  on_macos do
    if Hardware::CPU.arm?
      url "$base/raemote-darwin-arm64.tar.gz"
      sha256 "$arm_mac"
    else
      url "$base/raemote-darwin-x86_64.tar.gz"
      sha256 "$intel_mac"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "$base/raemote-linux-arm64.tar.gz"
      sha256 "$arm_linux"
    else
      url "$base/raemote-linux-x86_64.tar.gz"
      sha256 "$intel_linux"
    end
  end

  def install
    bin.install "raemote", "raemoted"
  end

  service do
    run [opt_bin/"raemoted"]
    keep_alive true
    log_path var/"log/raemote.log"
    error_log_path var/"log/raemote.log"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/raemote --version")
  end
end
EOF
