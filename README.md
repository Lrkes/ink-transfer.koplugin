# Ink Transfer for KOReader

Ink Transfer is a small, on-demand local Wi-Fi receiver for a jailbroken Kindle running KOReader. Paste a direct HTTP(S) download link, BitTorrent v1 magnet link, or hexadecimal/Base32 v1 info hash from your phone or laptop, and the Kindle downloads the file itself. Downloads are saved into the Kindle's `/Audiobooks` directory by default. It does not search online catalogs. Use links for content you have permission to download.

## Install and use

1. Download `audiobookdownloader.koplugin.zip` from this repository's [releases](https://github.com/Lrkes/ink-transfer.koplugin/releases).
2. Exit KOReader, connect the Kindle by USB, and extract the contained `audiobookdownloader.koplugin` folder into its `koreader/plugins` folder.
3. Reopen KOReader. Enable Wi-Fi, then open **Tools → Ink Transfer → Paste from phone or laptop**. The first run may download a verified ARM download engine.
4. Open the **HTTP** address shown on your Kindle in another device's browser on the same local network. Enter the displayed code, paste a link, optionally name the audiobook, and choose **Download on Kindle**.
5. Follow the download status in the webpage or use **Show receiver status** in KOReader. When finished, choose **Stop receiver**. A stopped download retains incomplete files. Retrying the same link with the same name can resume a partial download.

The receiver is available only on demand. It listens on the local Wi-Fi address at fixed port 8765; the IP itself is assigned by your router. A DHCP reservation on the router can make that address persistent. It binds to the local Wi-Fi address and temporarily allows its TCP port from the local subnet through the Kindle's runtime firewall. The rule is removed when the receiver stops normally, and the receiver stops after 20 idle minutes. No firmware files are changed. Torrent downloads depend on available peers; info hashes without trackers rely on DHT discovery.

## Updating

In the [Storefront plugin](https://github.com/ultimatejimmy/storefront.koplugin), find the installed Ink Transfer plugin, choose **Match with URL**, and give it `https://github.com/Lrkes/ink-transfer.koplugin`. Future releases can then be checked and installed from Storefront. Stop the receiver before updating and restart KOReader afterward.

The download engine is stored separately under `koreader/audiobook-downloader/bin` so plugin updates do not need to fetch it repeatedly. Older installations migrate their verified bundled engine automatically. If it is absent, Ink Transfer fetches aria2 1.37.0 from [its upstream static ARM build release](https://github.com/abcfy2/aria2-static-build/releases/tag/1.37.0), verifies both the archive and extracted binary against pinned SHA-256 digests, and uses it locally. aria2 is GPL-2.0 software; [source code](https://github.com/aria2/aria2) and the [static build recipe](https://github.com/abcfy2/aria2-static-build) are available from the maintainers. Ink Transfer releases do not redistribute that binary.

## Development

Use a current Go toolchain and run `go test ./...`. `./build-release.sh` builds a statically linked Linux ARMv7 soft-float binary and packages the Lua entry point and CA bundle. It expects the system public CA certificates in `/etc/ssl/certs/ca-certificates.crt`, or an alternate file supplied through `CA_BUNDLE`.

Unit tests cover URL handling, info hashes, confined download paths, opaque browser origins, and pairing/session protection. Desktop integration testing covered local HTTP and magnet downloads using a locally seeded test recording and the temporary Kindle firewall rule lifecycle. Kindle Paperwhite 4 support is the target firmware/platform.
