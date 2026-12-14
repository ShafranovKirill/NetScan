# NetScan — 0.2.0

Updated: 2026-11-18 11:35 Europe/Moscow.

Goal and authorization: installable Russian-language proxy scanner, prioritized user-supplied IPv4 subnet queue, search3128, optional proxy authentication, verified Google/Example HTTPS, stop after N working results. User approved implementation/testing and publishing installers to GitHub Releases. Latest UX request: sidebar pages, no slogan or numbered panels, separate strict IPv4 and mask default /24; supplied PNG logo. Default working mode; main must remain untouched.

Implemented and merged through PR1 into develop: new sidebar UX, strict IPv4 and /24 mask with single-IP shortcut, saved numeric preferences, OS credential vault (Secret Service/Linux, Credential Manager/Windows), user logo across application/icons/installers. Defaults on this device are configured in OS vault; never copy credentials or real inventories into repository or release notes.

Core scanner: bounded concurrency, priority by subnet, pause/stop, exact N working result limit, per-client proxy routing, Basic only after407, TLS verification, CSV export/recheck. No system networking, DNS, Throne or proxy settings changed. Network verification showed success with current local credentials; do not record values here.

Validation:22 targeted tests pass; source and frozen GUI lifecycle pass. Compatible Linux binary built in Debian12 container (glibc2.36), actual DEB installation/start/removal and AppImage startup passed in Debian12 before upload. RPM metadata inspected; Fedora GUI launch validated. UI screenshots inspected. No external full subnet sweep. Existing initial GUI may remain open; avoid terminating an active user scan.

Packaging/release: GitHub Actions registered successfully after an initial delay. Release v0.2.0 is published with Linux RPM/DEB/AppImage and Windows Setup EXE/portable ZIP: https://github.com/ShafranovKirill/NetScan/releases/tag/v0.2.0 . Both cloud builds passed, including DEB and Windows installer install/start/remove tests and AppImage smoke. Cloud test count22. Run: https://github.com/ShafranovKirill/NetScan/actions/runs/44267440319 . PR1 merged: https://github.com/ShafranovKirill/NetScan/pull/1 . Release commit f3a5e7fb2097d6bd0b317c6f5c1a0895ab910f7f; main untouched.

Local new UI launched and full live UI worker scan passed with local vault defaults. Original earlier app window may also remain open; do not terminate an active user scan. Logo supplied by user is preserved in packaging/netscan.png. Private diagnostic screenshot stays outside Git in the chat outputs directory.

Compatibility: hosted Linux assets require glibc>=2.35, local Debian12 assets require2.36. All builds x86_64; unsigned. Basic only, no NTLM/Digest/Kerberos/web portal. AppImage fallback --appimage-extract-and-run. Future release: bump version, commit to working branch, review/integrate develop, push matching version tag. Optional manual workflow requires selecting the matching existing tag ref. GHCR is not required. Earlier v0.1.0 tag has no release; leave history intact.

Continue: `.venv/bin/python -m netscan`; tests `QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest -q`; packaging `packaging/README.md`. Check Actions and assets before claiming future release delivery. Do not use main. Never include credentials in screenshots of parameter page or diagnostic logs.


## 0.2.1 follow-up
User requested removing logo from sidebar and keeping only NetScan name; logo remains window/application/installer icon. Source inventory import TXT is prepared outside Git, first current subnet then other networks ranked by a lightweight check of each listed .1 endpoint on3128; this is a heuristic, not an exhaustive subnet scan. No private inventory or credentials committed.

0.2.1 published successfully through Actions: https://github.com/ShafranovKirill/NetScan/releases/tag/v0.2.1 . PR2 merged, release commitde3a56b; cloud tests and Linux/Windows package install checks passed. User subnet import file generated in chat outputs,65 unique networks with current network first. Representative .1/.21/.200 checks did not find additional verified proxies outside the known current network. User is now discussing potential additions (Throne/Nekoray export etc.); no implementation of new features approved yet.


## 0.3.0 approved scope
User approved nearest proposed update: quick share-link export for selected working proxies (Throne/Nekoray), bulk selection/copy, optional TXT exports and automatic credential-free result persistence. Keep existing ready-to-use defaults and system connection untouched. No auto-switching, background monitors or scan-resume implemented. URI format matched against official Nekoray fmt/Link2Bean.cpp QUrl parser and Throne protocol reference. Private live tests and exports must stay outside Git.

0.3.0 delivered: https://github.com/ShafranovKirill/NetScan/releases/tag/v0.3.0 . PR3 merged, release commit4a319e7; source32 tests and hosted Linux/Windows installer smoke checks passed. Run44305279312. All five installer types published. Generated share link was parsed with QUrl and performed real authenticated Google HTTPS204 with TLS validation. Main untouched. Export uses current credential fields; history is credential-free snapshots only, no queue-resume or stability scheduling. UI reviewed via work/export-preview.png (not committed).


0.3.1 fix approved by user: plain HTTP URLs did not import in installed Throne1.4.1. User provided native throne://add/Base64(JSON outbound) example. Main copy/TXT now native Throne schema type/http, server, server_port, tag and current credentials when enabled (even rows that did not challenge during scan). HTTP links retained separately for Nekoray. No client restart or system/network settings changes. User examples contain credentials; never commit their actual payloads.

0.3.2 user steering: user confirmed native Throne import works and requested one Export to VPN client button with a choice. Menu now provides Throne native links and Nekoray plain HTTP URLs (no fragment), clipboard/TXT for each. Both use current credentials when explicitly enabled, independent of scan challenge status. User examples must never be saved in Git.


## Working import confirmed; save requested
On2026-11-18 user confirmed both client paths work: native throne://add/ in Throne, plain HTTP links in Nekoray using its «Вставить как ссылку» action. Previous Squid ERR_INVALID_URL/Requesting subscription log resulted from subscription-download mode, not an invalid proxy format. Do NOT replace working Nekoray HTTP export with an unverified native format. No code was changed after this confirmation; only docs. User explicitly requested saving current work.
Current accepted source: develop release commit75454eb, PR4 and PR5 merged, tagv0.3.2 pushed;34 tests passed, installers running via Actions44311573782. Current source app0.3.2 launched without installation, system networking/active client connection preserved. No actual credentials or private export files committed.

Final save: v0.3.2 installers published at https://github.com/ShafranovKirill/NetScan/releases/tag/v0.3.2 ; cloud test, Linux and Windows package jobs all succeeded. README and release notes document Nekoray's correct paste-as-link action. Clean develop, main untouched; no further implementation pending.

## 0.4.0 · Throne integration and quick checks

The agreed update adds local Throne import, a separately managed routing profile,
the RU services and the complete pinned mobile domain preset, one-address on-demand
download speed, and Home actions for the classic proxy and the first verified
proxy. The default priority subnet is 10.133.51.0/24. Seed data for the academic
network remains in the user's local NetScan data folder, outside Git and public
packages. The regular scan continues to use the user's configured queue.

Throne discovery uses the local thronectl and the documented API. An installed
desktop instance needs its API enabled in its integration settings once.
NetScan can accept the connection settings from the clipboard and optionally
save the key in the OS vault. Profile import passes credential-bearing links
through stdin. Routes are cloned from the current ordinary route, so disabling
the managed profile can return to the original. No desktop API settings were
changed during development.

Verified with an isolated Throne 1.4.1 instance: initial import, deduplication,
apply the complete mobile list plus a custom outbound, reapply while running,
and switch back. Ran 38 focused source and packaging tests and inspected Home and Routes
rendering. A loopback test subscription also imported, refreshed and was deleted through the API. The wheel contains the pinned mobile list and its upstream license.

Further design discussion: an explicit Academy/Mobile mode can snapshot and
restore the running profile, route and Tun state. The API supports starting and
stopping profiles, setting Tun mode, and subscription group creation, refresh,
deletion and testing. A synthetic native chain import was rejected by 1.4.1;
use a Throne-created chain for the initial workflow and verify supported group
front-proxy configuration before automating chains. Subscription fetching and
profile tests over the academic path need separate verification. These ideas
are outside this version.

## 2026-12-09 · Desktop controls and subscriptions

Branch `feat/throne-integration` now includes the Home connection panel, subscription groups and node latency tests, a quick RU route switch and settings reset. The primary subnet is the default scan scope. Include the rest of the saved queue explicitly. Nekoray export is optional under Settings. Connection management uses the user's local Throne API. The first Home connection change saves the previous profile, route and modes for restoration. Existing VPN chains can be selected. TUN privilege is supplied by Throne.

Tested against an isolated Throne 1.4.1 on loopback. Home applied and disabled the RU preset, selected direct mode and restored the previous state. A local subscription fixture verified create, download, update and delete. The user's live TUN and real subscription providers were not exercised. UI and core checks ran offscreen on Linux.

## 2026-12-09 · Throne API onboarding and academic subscriptions

NetScan accepts both lines from Throne's Copy for scripts button, checks the local API and saves the verified key in the OS password vault. The scan results can be added directly to Throne. Managed subscriptions download through the classic academic HTTP proxy. Chain candidates are tested sequentially before saving. Isolated Throne 1.4.1 tests exercised routing and HTTP CONNECT with VLESS. The desktop API answered on port 9095. The classic academic proxy refused connections during the live check, so a real provider refresh through that proxy remains unverified.

## 2026-12-09 · Graphite workspace (0.5.0)

Branch feat/graphite-workspace builds on the local Throne integration. PySide6-Fluent-Widgets 1.11.3 supplies the controls. Both logo variants are packaged in netscan/data. The Home profile remembers the selected academic HTTP hop, optional tested VPN and TUN preference. Scan contains the network queue and preferences. At startup, a failed local API check opens the setup dialog. Standalone scan hides the Throne controls. The Throne page previews cleanup using per-instance receipts, preserving unverified legacy objects.

Checked initial setup, scanner-only navigation, clipboard reconnect, saved online startup and isolated Throne 1.4.1 cleanup. Updated Linux portable is installed in ~/.local/bin/netscan. Changing TUN on the user's live instance is outside the UI acceptance checks. No release or merge to develop.

## 2026-12-09 · Guided connection (0.6.0)

The full-height Home page offers a source picker with automatic discovery in the configured primary subnet and manual IPv4/port input. Its second step offers a VPN from any local or subscription group. Explicitly selected addresses persist independently of scan history. Group tests use Throne to verify the configured path; a URL probe can confirm access if exit IP lookup fails. Subscriptions can open local groups and test individual profiles. Routes include an offline snapshot of all three upstream lists and an atomic manual refresh pinned to one commit. The update uses the repository's Atom feed to work without an authenticated GitHub API quota.

## 2026-12-09 · Native chains and academic routing (0.7.0)

On feat/native-chain-control, Home selects existing Throne Chain Proxy profiles that start with the chosen HTTP source. Turning VPN off switches to its HTTP hop. The global NetScan rules profile directs the selected RU domains and allowlist networks to that hop, and other destinations use the active profile. The source picker checks classic first. Subscription tests show individual outcomes and create only temporary diagnostic profiles. Home reads the live Throne inbound to check internet and download speed. The Linux launcher uses the installed desktop application's data directory.

Validated the desktop API can read the existing HTTP → Xray VLESS chain. Isolated Throne 1.4.1 traffic checks covered the academic domain, its subdomain and the default outbound. The user's live TUN was not switched.

## 2026-12-09 · Two VPN setup options (0.8.0)

The VPN dialog can edit an explicitly selected native Chain Proxy in place or generate a separate verified Xray profile. The native base preference is scoped to the connected Throne API instance. Home remembers the last successful NetScan activation, shows live connection status and speed in the same card, and offers restoration of the pre-NetScan connection below. Existing saved native selections remain supported.

Tested both paths on isolated Throne 1.4.1 with loopback HTTP hops and an independent destination. The native config readback confirmed the selected order, a failed replacement restored it, and the generated Xray profile carried an HTTP request through the running Throne listener. The user's live chain was not edited.

## 2026-12-09 · Global-only allowlist and simple VPN picker (0.9.0)

The VPN dialog shows subscriptions and local groups as tabs. Selecting a supported server creates a two-hop Xray profile immediately. Group tests are optional, sequential and interruptible. The Xray document contains only server settings and the dialer connection between hops. Allowlisted domains and IPs are managed exclusively by the global Throne route. Its academic HTTP target is pinned when applying rules; switching active profiles in Throne or connecting from NetScan preserves that target. The Routes page reports the applied destination and group-specific overrides.

Isolated Throne 1.4.1 traffic checks sent matched and unmatched domains through an Xray profile, a separate HTTP profile and a native chain with a different entry. All six paths used the expected outbound. No live desktop route changes were needed.

## 2026-12-09 · Compact Home and faster VPN checks (0.9.1)

Global allowlist activation is confined to Routes. Scanner imports add profiles only. Home keeps the last successful connection, speed test and activation; restoration remains in Throne settings. The VPN picker remembers the chosen group and node per API instance. Selection remains independent of optional tests for the highlighted node or the group. Group checks submit verified two-hop test configs in batches of up to six to Throne's URL latency runner under its current concurrency settings.

On isolated Throne 1.4.1, three synthetic endpoints took 2.56 seconds as three single checks and 0.85 seconds as a batch. Cleanup restored the original profile inventory. 49 targeted tests passed.

## 2026-12-09 · Live connection control (0.10.0)

Home polls the Throne connection every two seconds and checks the active profile again before stopping. The separate VPN-off action keeps the academic HTTP connection. Verified idle, active and externally switched profiles on an isolated Throne 1.4.1. Release CI checks the installed application on Windows and Debian 12 amd64.

## 2026-12-10 · Single-address SOCKS5 check

The Scan page has a Classic (HTTP) / SOCKS5 selector. SOCKS5 accepts one IPv4 address, defaults to port 1080 and accepts optional per-check credentials. It verifies TCP and then both existing HTTPS targets through an explicit SOCKS5 proxy with TLS verification. The result is displayed in the panel. The subnet queue, HTTP result history and export use the classic mode.

Verified with an isolated SOCKS5 tunnel and a local HTTPS server for both targets, with optional and invalid credentials, upstream refusal, and a non-SOCKS reply. No academy network traffic was sent.

## 2026-12-10 · SOCKS5 subnet scanning

The Scan page reuses the subnet queue, scan controls and results table for SOCKS5. The scan checks port 1080 with no credentials and reports endpoints that pass both HTTPS checks. Selected subnet rows set the scope. Without selected rows, the mode uses the primary subnet and the existing queue checkbox. Manual single-address checks can still use credentials. SOCKS5 results are held in memory for the session.

The application uses the system's existing route to each proxy. On a host where a TUN device takes precedence over the Ethernet network, a diagnostic connection explicitly bound to Ethernet confirmed SOCKS5 internet access. Interface binding is outside the current app workflow. No system networking was changed.

## 2026-12-10 · Scan controls and TCP port inventory

The Scan page has three navigation items and a single start/stop control. Scan settings are grouped under Parameters. All ports uses selected subnet rows, with the primary network or configured queue as fallback. It records per-port TCP outcomes in memory and defaults to 500 concurrent connections and a one-second connect timeout. The HTTP and SOCKS5 modes retain their existing internet checks.

For a manually selected open endpoint, port 1080 uses SOCKS5 and every other port uses HTTP CONNECT. Two verified HTTPS responses confirm internet access. The inventory never schedules these proxy requests automatically.

## 2026-12-10 · Standalone LAN scanning and shutdown

When the local Throne API is offline, startup opens the Scan page. Connecting to Throne is an explicit action. Probes follow the OS route to the destination and work on a LAN-only computer. TCP inventory supports 1–2000 concurrent connections with a default of 500 and a one-second connect timeout. Stopping an HTTP/SOCKS5 scan interrupts in-flight sockets. Closing the window schedules a single shutdown that completes after outstanding work ends.

## 2026-12-12 · Throne key recovery

NetScan reads the saved Throne API key in the background. A locked or unavailable system vault triggers a retry without the paste dialog, and the key stays in the OS vault. An explicit connection to an already-running Throne checks the stored key before asking for a replacement.

## 2026-12-12 · Subscription list and saved VPN selection

The subscription page refreshes its local list from Throne. The commands to download subscription updates were removed from the page. Home flushes the VPN selection to settings when selected. A successful profile listing that omits the saved profile marks the selection unavailable and preserves it for a later refresh.

## 2026-12-14 · Home route diagnostics

Home checks HTTPS through the active Throne listener and shows the result inline. A 200 response requires body data. The dedicated 204 endpoint accepts an empty response. “Сравнить маршруты” also checks the OS route without an explicit proxy on demand. TUN can carry both paths, so the comparison cannot prove VPN bypass. No network settings are changed. Live outage not reproduced.

## 2026-12-14 · Home diagnostics

Home keeps a compact status and opens the active connection details on demand. The two HTTPS probes measure response time, independently of Throne's first-hop latency and profile exit IP. A session change invalidates the displayed results. Speed and route comparison remain separate manual actions. The first-launch subnet list remains local because this repository is public. Tests exercise ordered first launch and subsequent edits using synthetic data.

## 2026-12-14 · Scan settings in the diagnostics build

Show the actual spin box ranges in both settings forms and the defaults in accessible tooltips. Retain the existing limits and saved preferences. The separate concurrency changes from fix/scan-limit-hints are excluded.

## 2026-12-14 · Fluent desktop 0.12.0

Branch feat/fluent-desktop includes the local home-diagnostics changes through ec4fd70.
Routes separates allowlists and per-domain rules. Search filters the displayed rows only.
Use Edit for an existing domain. A missing target must be reselected before saving.
The redesign also covers Home, the scan settings footer, empty tables and Throne setup.
Checked at 1000×680 and 1180×760 with isolated settings. 55 targeted Qt tests passed.
Local build uses work/socks5-check-venv/bin/python. Integration awaits design approval.

## 2026-12-14 · Home approved proxy list
Home checks only explicitly listed IPv4 endpoints, without forwarding stored credentials.
The session list is invalidated on edit. HTTP in the primary network goes first, then
remaining HTTP, SOCKS5 and one retry. A confirmed SOCKS5 result is diagnostic only
because the Home connection and route configuration expect HTTP.

## 2026-12-14 · Remember desktop choices
Restore the scan view after HTTP history loads. Selection stores row numbers alongside
the existing local queue. Keep the subnet preset local and respect user removals.
The Home picker offers the last verified HTTP endpoint without changing the selected
source or starting a check. Clearing HTTP results removes the shortcut. The full
approved proxy list remains session-only. NETSCAN_NO_HISTORY disables the shortcut.
