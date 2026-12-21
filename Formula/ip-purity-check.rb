class IpPurityCheck < Formula
  desc "Zero-dependency CLI to check proxy IP purity and AI Agent readiness"
  homepage "https://github.com/<YOUR_GITHUB_USER>/ip-purity-check"
  url "https://github.com/<YOUR_GITHUB_USER>/ip-purity-check/archive/refs/tags/v0.1.0.tar.gz"
  sha256 "REPLACE_WITH_ACTUAL_TARBALL_SHA256"
  license "MIT"

  depends_on "python@3.12"

  def install
    # 零第三方依赖：直接安装源码包到 libexec，并在 bin 下暴露可执行入口
    libexec.install "src/ip_purity_check"

    (bin/"ip-purity-check").write <<~EOS
      #!/bin/bash
      PYTHONPATH="#{libexec}" exec "#{Formula["python@3.12"].opt_bin}/python3.12" -m ip_purity_check "$@"
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ip-purity-check --version")
    assert_match "--proxy", shell_output("#{bin}/ip-purity-check --help")
  end
end
