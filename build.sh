#!/bin/bash
set -eu
cd "$(dirname "$0")"
id=local.network.FixEthernet
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
b=$tmp/build
install -Dm755 fix-ethernet "$b/files/bin/fix-ethernet"
install -m644 panel.py privacy.py "$b/files/bin/"
install -Dm644 "$id.desktop" "$b/files/share/applications/$id.desktop"
cat > "$b/metadata" <<META
[Application]
name=$id
runtime=org.gnome.Platform/x86_64/50
sdk=org.gnome.Sdk/x86_64/50
META
flatpak build-finish --command=fix-ethernet --share=network --share=ipc --socket=wayland --socket=fallback-x11 --talk-name=org.freedesktop.Flatpak "$b"
flatpak build-export "$tmp/repo" "$b" stable
flatpak build-bundle --runtime-repo=https://dl.flathub.org/repo/flathub.flatpakrepo "$tmp/repo" Fix-Ethernet-1.1-x86_64.flatpak "$id" stable
