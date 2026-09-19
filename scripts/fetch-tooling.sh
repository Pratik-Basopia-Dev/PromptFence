#!/usr/bin/env bash
# fetch-tooling.sh — Install third-party dependencies into /opt/PromptFence-3p/.
#
# Usage:
#   ./scripts/fetch-tooling.sh              # install to /opt/PromptFence-3p
#   ./scripts/fetch-tooling.sh --clean      # remove /opt/PromptFence-3p
#   ./scripts/fetch-tooling.sh --dev-clone  # clone repo to ~/PromptFence-Tooling for editing
#
# Requirements: git, git-lfs
#
# Build-time: all CMake files resolve 3p from /opt/PromptFence-3p.
# Dev-time:   clone to ~/PromptFence-Tooling, edit, push, then re-run this script.

set -euo pipefail

REPO="git@github.com:Pratik-Basopia-Dev/PromptFence-Tooling.git"
BRANCH="develop"
INSTALL_DIR="/opt/PromptFence-3p"
DEV_DIR="$HOME/PromptFence-Tooling"
SSH_KEY="$HOME/.ssh/id_promtclad"
GIT_SSH="ssh -i $SSH_KEY -o IdentitiesOnly=yes"

# ---- --clean: remove install dir ----
if [[ "${1:-}" == "--clean" ]]; then
    echo "Removing $INSTALL_DIR/ ..."
    rm -rf "$INSTALL_DIR"
    echo "Done."
    exit 0
fi

# ---- --dev-clone: clone repo for editing ----
if [[ "${1:-}" == "--dev-clone" ]]; then
    if [[ -d "$DEV_DIR/.git" ]]; then
        echo "$DEV_DIR already exists — pulling latest ..."
        cd "$DEV_DIR"
        GIT_SSH_COMMAND="$GIT_SSH" git pull --ff-only origin "$BRANCH"
        GIT_SSH_COMMAND="$GIT_SSH" git lfs pull
    else
        echo "Cloning PromptFence-Tooling into $DEV_DIR/ for development ..."
        GIT_SSH_COMMAND="$GIT_SSH" git clone --branch "$BRANCH" --single-branch "$REPO" "$DEV_DIR"
        cd "$DEV_DIR"
        git config user.name "Pratik-Basopia-Dev"
        git config user.email "pratik@promptclad.com"
        git config core.sshCommand "$GIT_SSH"
        GIT_SSH_COMMAND="$GIT_SSH" git lfs pull
    fi
    echo ""
    echo "Dev clone ready at $DEV_DIR/"
    echo "Edit, commit, push — then re-run: ./scripts/fetch-tooling.sh"
    exit 0
fi

# ---- Install: clone into temp dir, copy artifacts to /opt ----
echo "Installing third-party deps into $INSTALL_DIR/ ..."

# Ensure install dir exists.
if [[ ! -d "$INSTALL_DIR" ]]; then
    mkdir -p "$INSTALL_DIR" 2>/dev/null || {
        echo "Cannot create $INSTALL_DIR"
        echo "Run:  sudo mkdir -p $INSTALL_DIR && sudo chown \$(whoami) $INSTALL_DIR"
        exit 1
    }
fi

# Clone to a temp dir (or use dev clone if present).
TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

echo "Cloning PromptFence-Tooling ..."
GIT_SSH_COMMAND="$GIT_SSH" git clone --branch "$BRANCH" --single-branch --depth 1 "$REPO" "$TMPDIR/repo"
cd "$TMPDIR/repo"
GIT_SSH_COMMAND="$GIT_SSH" git lfs pull

# Copy all library dirs (exclude .git).
echo "Copying libraries to $INSTALL_DIR/ ..."
for d in */; do
    name=$(basename "$d")
    [[ "$name" == ".git" ]] && continue
    # rsync: fast, skip unchanged files.
    rsync -a --delete "$d" "$INSTALL_DIR/$name/"
done

# Copy top-level files.
cp -f README.md "$INSTALL_DIR/" 2>/dev/null || true
cp -f MANIFEST.md "$INSTALL_DIR/" 2>/dev/null || true

cd /

# ---- Extract xberg FFI tarballs ----
echo "Extracting xberg FFI tarballs ..."
for tarball in "$INSTALL_DIR"/xberg/xberg-ffi-*.tar.gz; do
    [[ ! -f "$tarball" ]] && continue
    name=$(basename "$tarball" .tar.gz)
    target="$INSTALL_DIR/xberg/$name"
    if [[ -d "$target" ]]; then
        echo "  $name — already extracted, skipping"
    else
        echo "  $name — extracting ..."
        tar xzf "$tarball" -C "$INSTALL_DIR/xberg/"
    fi
done

# ---- Build xberg-detect-ffi if needed ----
if [[ -f "$HOME/.cargo/env" ]]; then
    source "$HOME/.cargo/env"
fi

if [[ ! -f "$INSTALL_DIR/xberg-detect-ffi/lib/linux-x86_64/libxberg_detect_ffi.a" ]] && command -v cargo &>/dev/null; then
    echo "Building xberg-detect-ffi ..."
    cd "$INSTALL_DIR/xberg-detect-ffi"
    ./build.sh
elif [[ -f "$INSTALL_DIR/xberg-detect-ffi/lib/linux-x86_64/libxberg_detect_ffi.a" ]]; then
    echo "xberg-detect-ffi archive already built."
else
    echo "WARNING: Rust not found — xberg-detect-ffi archive not built."
    echo "         Install Rust 1.95.0 and run: cd $INSTALL_DIR/xberg-detect-ffi && ./build.sh"
fi

# ---- Summary ----
echo ""
echo "=== 3p installed ==="
echo "Location: $INSTALL_DIR/"
echo "Libraries:"
for d in "$INSTALL_DIR"/*/; do
    name=$(basename "$d")
    echo "  $name"
done
echo ""
echo "All CMake builds resolve 3p from $INSTALL_DIR/"
echo "To edit 3p sources: ./scripts/fetch-tooling.sh --dev-clone"
