#!/usr/bin/env bash
# Prints the Homebrew formula for a release, using its checksums.txt.
#
#   hack/brew-formula.sh v0.2.0 dist/checksums.txt > can-i-lose-data.rb
#
# The formula installs the prebuilt binary, so users do not need Go.
set -euo pipefail

tag=${1:?usage: brew-formula.sh TAG CHECKSUMS_FILE}
sums=${2:?usage: brew-formula.sh TAG CHECKSUMS_FILE}
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "tag must look like v1.2.3, got $tag" >&2; exit 1; }

base="https://github.com/mokshitha-y/can-i-lose-data/releases/download/$tag"
sha() {
  local file="can-i-lose-data_${tag}_$1.tar.gz" line
  line=$(grep " ${file}\$" "$sums") || { echo "$file is not in $sums" >&2; exit 1; }
  echo "${line%% *}"
}

cat <<RUBY
class CanILoseData < Formula
  desc "Find Kubernetes credentials that can destroy data beyond recovery"
  homepage "https://github.com/mokshitha-y/can-i-lose-data"
  version "${tag#v}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "$base/can-i-lose-data_${tag}_darwin_arm64.tar.gz"
      sha256 "$(sha darwin_arm64)"
    end
    on_intel do
      url "$base/can-i-lose-data_${tag}_darwin_amd64.tar.gz"
      sha256 "$(sha darwin_amd64)"
    end
  end

  on_linux do
    on_arm do
      url "$base/can-i-lose-data_${tag}_linux_arm64.tar.gz"
      sha256 "$(sha linux_arm64)"
    end
    on_intel do
      url "$base/can-i-lose-data_${tag}_linux_amd64.tar.gz"
      sha256 "$(sha linux_amd64)"
    end
  end

  def install
    bin.install "can-i-lose-data"
    # Also usable as a kubectl plugin: kubectl can-i-lose-data ...
    bin.install_symlink "can-i-lose-data" => "kubectl-can_i_lose_data"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/can-i-lose-data --version")
    assert_match "--serviceaccount", shell_output("#{bin}/can-i-lose-data 2>&1", 2)
  end
end
RUBY
