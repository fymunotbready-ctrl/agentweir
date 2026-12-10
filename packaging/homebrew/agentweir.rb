# Homebrew formula for agentweir (tap: homebrew-agentweir).
# Generated for one tag by scripts/render-homebrew-formula.sh; edit the template
# packaging/homebrew/agentweir.rb.in, not the rendered Formula file. Builds from
# source, so it works on both Apple silicon and Intel Macs.
class Agentweir < Formula
  desc "Default-deny egress proxy and hash-chained audit log for AI agents (early prototype)"
  homepage "https://github.com/fymunotbready-ctrl/agentweir"
  url "https://github.com/fymunotbready-ctrl/agentweir/archive/refs/tags/v0.3.0.tar.gz"
  sha256 "b54aca21e32fc7fe652c41f28a4b71e9c3f53b10a5267b887a8480c78dc0c5c3"
  license "FSL-1.1-MIT"
  version "0.3.0"

  def install
    system "make", "VERSION=#{version}"
    bin.install "agentweir"
  end

  test do
    assert_match "PASS", shell_output("#{bin}/agentweir selftest")
    assert_match version.to_s, shell_output("#{bin}/agentweir version")
  end
end
