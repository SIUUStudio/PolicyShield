# PolicyShield 4.2

Local privacy and security hardening for jailbroken iOS, rootless and RootHide (15+) and rootful (13–14). No subscription, no PolicyShield server, and it leaves the VPN slot free.

> **Status:** 4.2 builds all three packages. RootHide and rootful have not been tested on a device.

## Requirements

- Rootless jailbreak on iOS 15 or later (`iphoneos-arm64` package), rootful jailbreak on iOS 13–14 (`iphoneos-arm` package), or RootHide on iOS 15 or later (`iphoneos-arm64e` package)
- On RootHide, apps that you have hidden from the jailbreak do not load PolicyShield
- Selective JIT Lockdown needs iOS 16; on older versions only its pop-up blocking applies
- On iOS 13, photo metadata removal may not apply to Safari uploads
- `mobilesubstrate` (or a compatible provider such as ElleKit) and `preferenceloader`

## Presets

Settings are under **Settings → PolicyShield**. The default is **Strict**. Changing any switch in a preset shows it as Custom.

| Feature | Balanced | Strict | Paranoid |
|---|:-:|:-:|:-:|
| Tracking parameter removal | ✓ | ✓ | ✓ |
| Punycode warnings | ✓ | ✓ | ✓ |
| Mail remote image blocking | ✓ | ✓ | ✓ |
| Domain sinkhole | ✓ | ✓ | ✓ |
| Photo metadata removal | ✓ | ✓ | ✓ |
| Selective JIT Lockdown | | ✓ | ✓ |
| Notification sanitizer | | ✓ | ✓ |
| HTTPS-Only | | ✓ | ✓ |
| WebRTC and device guard | | ✓ | ✓ |
| Link preview guard | | ✓ | ✓ |
| Block all previews and shorteners | | | ✓ |
| Clipboard guard | | | ✓ |
| User-agent spoofing (Mobile Chrome) | | | ✓ |
| Research decoys | | | ✓ |

## Network protection

### Domain sinkhole
Blocks listed ad, tracker and phishing domains, including their subdomains, in Safari and third-party apps. It works at three points: `getaddrinfo`, `NSURLSession` and WebKit content rules.

- A small built-in list is active before the first download.
- **Update Community Phishing/Tracker Blocklist** downloads [StevenBlack/hosts](https://github.com/StevenBlack/hosts) and the [Block List Project phishing list](https://github.com/blocklistproject/Lists) over HTTPS. Updates are manual.
- Add your own domains under **Blocked**.

## Web protection (Safari and Mail web views)

- **Tracking removal:** strips `utm_*`, `fbclid`, `gclid` and similar parameters.
- **Punycode warnings:** flags names that can imitate other sites.
- **HTTPS-Only:** tries HTTPS first and asks before using HTTP.
- **Selective JIT Lockdown:** applies Lockdown Mode restrictions to untrusted sites and blocks automatic pop-ups.
- **WebRTC and device guard:** restricts WebRTC to relay connections and hides media devices on untrusted sites. Video calls may fail.
- **User agent:** Default, Desktop Safari, Mobile Chrome or Custom, for untrusted sites.

## Links and messages

- **Link preview guard:** in Messages and third-party apps that use Apple's LinkPresentation, allows previews only for trusted, unsuspicious links.
- **Suspicious link warnings:** Safari and Messages warn about untrusted Punycode, public IP address and shortened links.
- **Paranoid blocking:** blocks all link previews, and blocks known URL shorteners. This breaks `t.co` links from X.

iMessage previews are normally built by the sender's device. Messages coverage is best-effort, since it may use private calls that these hooks miss.

## Photo metadata removal

Removes GPS location and camera details from image copies loaded by Safari and third-party apps. Your photo library is not changed. If metadata can't be removed, the image load fails instead of sharing it.

Videos are not covered.

## Mail, notifications and clipboard

- **Mail images:** blocks remote images in Mail.
- **Notification sanitizer:** removes untrusted links and attachments from data passed to app notification extensions, and limits the attachment types they can add.
- **Clipboard guard:** blocks reads in third-party apps without a recent tap. This can break paste and code autofill.
- **Copy cleaning:** strips tracking parameters from links copied in Safari and third-party apps.

## Experimental

**Research decoys** add fake virtualization markers to web content processes. They may destabilize pages and are not proven to stop any attack.

## Controls and data

- **Enable PolicyShield:** master switch.
- **Trusted Domains:** skip most protections, including the sinkhole. Defaults to `apple.com, icloud.com`.
- **Exempt Apps:** separate bundle ID lists for the clipboard guard, and for the sinkhole and photo stripping.
- **Recent Blocked Activity:** up to 50 recent events. Stored on the device, without full URLs.
- **Copy / Import Rules:** backs up trusted domains through the clipboard.
- **Reset to Defaults:** restores all settings.

PolicyShield's own download is the blocklist update, which connects to GitHub.

## Limitations

- The sinkhole does not cover Mail, other system apps or app extensions.
- In-app web views may load a first page before content rules are ready.
- If an app's sandbox can't read PolicyShield's files, default protections stay on there, and custom domains, exemptions and the downloaded list may not apply.
- Blocklists are never complete. Keep iOS updated where you can and check links before opening them.

## Building

**GitHub Actions:** run **Build PolicyShield**, then download `PolicyShield-rootless-deb`, `PolicyShield-roothide-deb` or `PolicyShield-rootful-deb`.

**Manually:** you need [Theos](https://theos.dev), `ldid`, `dpkg` and `iPhoneOS16.5.sdk` from [theos/sdks](https://github.com/theos/sdks).

```sh
make clean package FINALPACKAGE=1              # rootless: on macOS with Xcode
make clean package FINALPACKAGE=1 ROOTHIDE=1   # RootHide: on macOS, with github.com/roothide/theos
make clean package FINALPACKAGE=1 ROOTFUL=1    # rootful: Linux toolchain or Xcode 11.7
```

Rootful needs a different arm64e ABI from the other two, so don't swap the toolchains.

## License

MIT. See [LICENSE](LICENSE). Downloaded blocklists belong to their own projects and licenses.
