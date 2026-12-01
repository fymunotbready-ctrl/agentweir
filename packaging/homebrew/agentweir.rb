# Homebrew formula for agentweir (tap: homebrew-agentweir).
# Generated for one tag by scripts/render-homebrew-formula.sh; edit the template
# packaging/homebrew/agentweir.rb.in, not the rendered Formula file. Builds from
# source, so it works on both Apple silicon and Intel Macs.
class Agentweir < Formula
  desc "Default-deny egress proxy and hash-chained audit log for AI agents (early prototype)"
  homepage "https://github.com/fymunotbready-ctrl/agentweir"
  url "https://github.com/fymunotbready-ctrl/agentweir/archive/refs/tags/v0.3.0.tar.gz"
  sha256 "b9ef6282c503ad5ce92ef54628ebedea28cd6b134c6a9646bfbdb2bbb328655d"
  license "MIT"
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
