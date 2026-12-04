#!/usr/bin/env bash
# Renders .krew.yaml the way krew-release-bot does and checks that the result
# is a valid plugin manifest. The bot writes "uri: ..." followed by a newline
# and exactly four spaces before "sha256:", so the template's indentation has
# to match; a mismatch is only reported when a release is published.
set -euo pipefail
template="${1:-.krew.yaml}"
# The Ruby program is in single quotes on purpose: the shell must not expand it.
# shellcheck disable=SC2016
ruby -ryaml -e '
  src = File.read(ARGV[0])
  out = src.gsub(/\{\{\s*addURIAndSha\s+"([^"]+)"\s+\.TagName\s*\}\}/) do
    "uri: #{$1}\n    sha256: #{"0" * 64}"
  end.gsub(/\{\{\s*\.TagName\s*\}\}/, "v0.0.0")
  abort "template still has unrendered actions" if out.include?("{{")
  doc = YAML.safe_load(out)
  platforms = doc.dig("spec", "platforms") or abort "no spec.platforms"
  abort "no platforms" if platforms.empty?
  platforms.each_with_index do |p, i|
    %w[selector uri sha256 bin].each do |k|
      abort "platform #{i}: missing #{k}" unless p.key?(k)
    end
    abort "platform #{i}: uri does not use the tag" unless p["uri"].include?("/v0.0.0/")
  end
  short = doc.dig("spec", "shortDescription").to_s
  abort "shortDescription is #{short.length} characters (max 50)" if short.length > 50
  puts "#{doc.dig("metadata", "name")}: #{platforms.length} platforms render correctly"
' "$template"
