# Homebrew 发行指南

本工具保持 **零第三方 Python 依赖**，因此 Homebrew Formula 极简，不需要维护复杂的 Python wheel `resource` 列表。

---

## 一、仓库准备

1. 在 GitHub 创建主仓库，例如：`https://github.com/showchi/ip-purity-check`。
2. 推送本目录代码到 `main` 分支：
   ```bash
   git init
   git add .
   git commit -m "feat: initial release v0.1.0"
   git branch -M main
   git remote add origin https://github.com/showchi/ip-purity-check.git
   git push -u origin main
   ```
3. 打版本 Tag 并推送（GitHub 会自动生成源码 tarball）：
   ```bash
   git tag v0.1.0
   git push origin v0.1.0
   ```

---

## 二、计算 Tarball 的 `sha256`

```bash
curl -fsSL https://github.com/showchi/ip-purity-check/archive/refs/tags/v0.1.0.tar.gz | shasum -a 256
```

把输出填入 [Formula/ip-purity-check.rb](../Formula/ip-purity-check.rb) 中的：
- `homepage`
- `url`
- `sha256`

---

## 三、建立你的 Homebrew Tap（推荐个人发行方式）

Homebrew 不要求新工具立刻进入官方 `homebrew-core`，个人或团队最标准的发行方式是建一个名为 **`homebrew-tap`** 的仓库：

1. 在 GitHub 新建公开仓库：`https://github.com/showchi/homebrew-tap`。
2. 将 `Formula/ip-purity-check.rb` 复制到该仓库的 `Formula/ip-purity-check.rb` 并提交推送。
3. 之后任何 macOS/Linux 用户都可以直接用两条命令安装和升级：
   ```bash
   brew tap showchi/tap
   brew install ip-purity-check

   # 升级
   brew update && brew upgrade ip-purity-check
   ```

---

## 四、本地预验证（发布前必跑）

在把 Formula 推送到 Tap 前，可以用 Homebrew 在本地做安装和测试校验：

```bash
brew install --build-from-source ./Formula/ip-purity-check.rb
brew test ip-purity-check
ip-purity-check --version
ip-purity-check --help
```

如果本地验证没问题，再推送到 `homebrew-tap` 仓库即可。

---

## 五、后续版本发布 checklist（CI 为唯一 Release 发布源）

1. 更新 `src/ip_purity_check/__init__.py`、`pyproject.toml` 与 `macos/build_app.sh` 中的版本号（如 `0.2.6`）。
2. 本地跑通测试：
   - Python：`python3 -m unittest discover -s tests -v`
   - macOS：`swift test --package-path macos`
3. 提交、打 tag 并推送（`git tag v0.2.6 && git push origin main v0.2.6`）。**不要在本地手动执行 `gh release create`**，避免与 GitHub Actions 冲突或导致 DMG SHA-256 不一致。
4. 等待 GitHub Actions `Release` workflow 自动完成测试、打包签名 DMG 并创建 GitHub Release，从 workflow Summary 或 Release Notes 获取 `IPPurityBar-<ver>.dmg` 的 `sha256`。
5. 计算源码 tarball 的 `sha256`，并同步更新本仓库 `Formula/ip-purity-check.rb` 与 `homebrew-tap` 中的 `Formula/ip-purity-check.rb`、`Casks/ip-purity-bar.rb`。
