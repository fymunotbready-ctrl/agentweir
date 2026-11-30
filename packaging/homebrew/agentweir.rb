# Homebrew formula for agentweir (tap: homebrew-agentweir).
# Generated for one tag by scripts/render-homebrew-formula.sh; edit the template
# packaging/homebrew/agentweir.rb.in, not the rendered Formula file. Builds from
# source, so it works on both Apple silicon and Intel Macs.
class Agentweir < Formula
  desc "Default-deny egress proxy and hash-chained audit log for AI agents (early prototype)"
  homepage "https://github.com/fymunotbready-ctrl/agentweir"
  url "https://github.com/fymunotbready-ctrl/agentweir/archive/refs/tags/v0.2.2.tar.gz"
  sha256 "5e9b282716be15c2a97490a7fa1835c054c1f32f18d98e53891132de8a18c349"
  license "MIT"
  version "0.2.2"

  def install
    system "make", "VERSION=#{version}"
    bin.install "agentweir"
  end

  test do
    assert_match "PASS", shell_output("#{bin}/agentweir selftest")
    assert_match version.to_s, shell_output("#{bin}/agentweir version")
  end
end
