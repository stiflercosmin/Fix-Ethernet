# Fix Ethernet 1.1

GTK 4 desktop utility for x86-64 Linux, targeting Bazzite and Fedora with NetworkManager. This is a local unsigned build. Install only from a source you trust.

## Install or update

From the bundle folder, run

    flatpak install --user --bundle ./Fix-Ethernet-1.1-x86_64.flatpak
    flatpak run local.network.FixEthernet

The bundle uses the same ID as 1.0. Use the same installation scope as before. Omit --user for an existing system installation. Flatpak may download GNOME Platform 50 from Flathub. An older manually installed shortcut may have the same title. The run command above selects the Flatpak.

## Network Privacy

Select a wired adapter, open Network Privacy and review the current settings on a familiar network before choosing Save baseline. The app checks at launch, when switching adapters and every minute while open. Check now refreshes immediately. Each adapter has one local baseline. When moving between networks, review before replacing it. Forget deletes that adapter's baseline.

Desktop notifications identify changed categories. Compare the previous and current readings in the tab. Ordinary changes include a router replacement, DHCP, a VPN, updates to certificate packages, and newly opened applications. The app cannot detect passive surveillance or establish whether a connection is malicious. A baseline can contain pre-existing changes.

- DNS servers and DNS-over-TLS mode describe the selected link. This is the system resolver setting, not proof of encryption for any request. Browser DNS-over-HTTPS, VPNs and other interfaces can differ.
- Gateway checks use the default routes on the selected link and the kernel neighbor cache. A missing cache entry is not a warning.
- KDE and GNOME desktop proxy settings are checked where available. Application overrides and environment proxy values are outside this check.
- System authorities are compared by p11-kit identifiers and labels. These are not certificate fingerprints. Individual browser trust stores and live TLS sessions are not inspected.
- Established TCP peers across all adapters are shown when available. Newly observed process names are flagged relative to the baseline. Unattributed peers, changes of IP alone, UDP and short-lived connections between checks are not flagged.
- Unavailable readings are not compared. Saving again replaces the whole baseline, including missing readings.

No external test requests are sent. Local baselines contain DNS and gateway addresses, desktop proxy mode and target digest, trust identifiers and names, and process names. TCP peer addresses and raw proxy URLs are excluded. Data is saved under ~/.var/app/local.network.FixEthernet/data/fix-ethernet/ with owner-only file permissions.

## Ethernet and permissions

The link speed is local, not an internet speed test. Reopen after adding adapters. Confirm the adapter before repairing. Renegotiation or reconnect can interrupt the connection. The app shares networking and has permission to run commands as your user outside Flatpak via org.freedesktop.Flatpak. The privacy checks add no Flatpak permissions and request no elevation. Host tools include ip, ss, nmcli, resolvectl, trust and kreadconfig6 or gsettings under /usr/bin. Missing tools limit the corresponding checks. Renegotiation uses pkexec and ethtool and can require administrator authentication. Reconnect reactivates an existing NetworkManager profile. Clear DNS cache uses systemd-resolved.

## Source and tests

Use python3 -B test_privacy.py from this directory with GTK 4 and PyGObject installed. Run bash build.sh on x86-64 Linux with the flatpak CLI to create the bundle. The launcher uses the desktop's network-wired icon. Remove the user install with flatpak uninstall --user local.network.FixEthernet.
