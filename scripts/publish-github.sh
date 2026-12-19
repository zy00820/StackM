#!/usr/bin/env bash
# 用法：先在本机执行 gh auth login，然后运行：
#   ./scripts/publish-github.sh [仓库名] [tag]
set -euo pipefail

REPO_NAME="${1:-StackM}"
TAG="${2:-v0.1.2}"
APK="dist/StackM-0.1.2-arm64-debug.apk"

if ! command -v gh >/dev/null 2>&1; then
  echo "未找到 gh，请先安装 GitHub CLI 并执行 gh auth login" >&2
  exit 1
fi
if ! gh auth status >/dev/null 2>&1; then
  echo "尚未登录 GitHub，请先执行：gh auth login" >&2
  exit 1
fi
if [ ! -f "$APK" ]; then
  echo "找不到 APK：$APK（请先完成构建）" >&2
  exit 1
fi

if ! git remote get-url origin >/dev/null 2>&1; then
  gh repo create "$REPO_NAME" --public --source=. --remote=origin --push
fi

gh release create "$TAG" "$APK" \
  --title "StackM $TAG" \
  --notes "StackM Android 测试版（arm64-v8a，debug 签名）"

OWNER_REPO="$(gh repo view --json nameWithOwner -q .nameWithOwner)"
echo
echo "gh-proxy 下载链接："
echo "https://gh-proxy.com/https://github.com/${OWNER_REPO}/releases/download/${TAG}/$(basename "$APK")"
