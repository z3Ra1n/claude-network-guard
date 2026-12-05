<div align="center">
  <img src="docs/images/icon.png" alt="Claude Network Guard" width="104" />

  # Claude Network Guard

  **Keep Claude Desktop on the network you selected, rather than letting macOS silently switch routes.**

  A lightweight macOS network guard inspired by short trips from Singapore.

  ![Version](https://img.shields.io/badge/version-0.9.3-475569) ![Status](https://img.shields.io/badge/status-preview-E0A458) ![Platform](https://img.shields.io/badge/macOS-Apple%20Silicon-111827) ![License](https://img.shields.io/badge/license-MIT-16A34A)

  [简体中文](README.md) · **English**

  [Motivation](#motivation) · [Four modes](#four-modes) · [Getting started](#getting-started) · [Limitations](#limitations) · [Verification](#verification)

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/running-dark.png">
    <img src="docs/images/running.png" alt="Claude Network Guard active session" width="840" />
  </picture>

  <sub>Screenshots use sample data. Version 0.9.3 is a preview.</sub>
</div>

> [!IMPORTANT]
> This independent, unofficial project manages network paths. It is not a VPN, proxy subscription, or account protection service. **No guarantee of zero leakage, account availability, or eligibility to use Claude.** Read [Limitations](#limitations), Anthropic's [Supported Regions Policy](https://www.anthropic.com/legal/supported-regions) and [terms](https://www.anthropic.com/legal). Singapore is supported; mainland China is not listed as supported. A Singapore roaming IP does not authorize use in an unsupported location.

## Motivation

Students in Singapore, including at NTU and NUS, often take their local SIM and Mac on short trips or home visits. International roaming may route traffic through the home carrier, but the actual exit depends on the carrier, plan, visited network and routing policy. A Singapore SIM does not guarantee a Singapore IP.

When a Mac has USB tethering, Wi-Fi and a VPN available, cable loss, hotspot interruption or VPN reconnection can silently change its network path.

Claude Network Guard aims to reduce accidental route changes **where Claude use is permitted**. Inspect a selected network, approve its observed exit IPs, and start a controlled desktop session. The project does not modify Claude or supply proxy nodes or a third-party chat relay.

<table>
<tr>
<td width="33%"><strong>Dedicated path</strong><br>USB mode aims to keep controlled Claude traffic on iPhone USB while other apps retain their network.</td>
<td width="33%"><strong>Verify before launch</strong><br>Check the exit IP, selected path and isolation component before approving.</td>
<td width="33%"><strong>Block on detected faults</strong><br>Require rechecking before recovery rather than silently relaxing protection.</td>
</tr>
</table>

## Four modes

| Mode | Claude's path | Other Mac apps | Guard behavior |
| --- | --- | --- | --- |
| Current network (normal) | Current Mac network | Unchanged | No strict isolation |
| **iPhone USB** | Selected iPhone USB | Usually retain Wi-Fi / VPN | Process isolation, USB relay, PF rules, exit checks |
| iPhone Wi-Fi hotspot | Selected system hotspot | Also use hotspot | Pin the path and monitor exit |
| Mac VPN | Selected system-wide VPN | Usually also use VPN | Pin the path and monitor exit |

When the Mac also has Wi‑Fi or VPN, USB mode uses it as a comparison line and requires a different exit (Wi‑Fi must not be the same iPhone's hotspot). With Wi‑Fi off and only USB attached, USB mode still starts and the whole Mac uses the phone. Hotspot mode may consume roaming data for the whole Mac; strict DNS and diagnostics can also use mobile data in USB mode.

<details>
<summary><strong>How it works</strong></summary>

```mermaid
flowchart LR
  A["Guard UI"] --> B["Background daemon"]
  B --> C["PF / path monitoring"]
  A --> D["Controlled Claude Desktop"]
  D --> E["Controlled child processes"]
  D --> F["USB relay"]
  E --> C
  F --> G["Selected iPhone USB"]
  C --> G
  H["Other Mac apps"] --> I["Original network"]
```

USB mode combines a restricted process group, process-level restrictions, macOS PF and an interface-bound relay. VPN and hotspot modes pin the selected system path. The daemon operates independently of the UI; controlled processes are paused during recovery checks. These are design properties, not proof of zero leakage in every fault condition.

See [architecture](ARCHITECTURE_USB.md) (Chinese).
</details>

## Getting started

### Requirements

| Item | Current scope |
| --- | --- |
| Mac | Apple Silicon; historical testing mainly on M1 Pro, macOS 27.2/27.2.1 |
| macOS | Deployment target 13; other versions have not completed compatibility testing |
| Phone | iPhone with Personal Hotspot; Android not supported |
| Browser (USB mode) | First-time USB exit approval needs a Chromium browser such as Chrome, Edge or Brave to open the test site; Safari alone cannot complete this step |
| Claude | Official signed Claude Desktop, not the web client or standalone CLI |
| Installation | Xcode Command Line Tools and administrator access; no developer account or server required |

### 1. Install

Quit Claude completely (⌘Q). Review the source from a trusted location, then run in the system Terminal:

```bash
git clone https://github.com/z3Ra1n/claude-network-guard.git ~/ClaudeNetworkGuard
cd ~/ClaudeNetworkGuard
./install.sh
```

The script builds the app locally and installs a privileged background component. Enter the administrator password yourself; never share it with an assistant or another person. If prompted to install Command Line Tools, install them and rerun the script. Keep Guard's background item enabled, and optionally enable notifications.

> Source-install preview; no Apple notarization claim. Review [install.sh](install.sh) and [component installation](scripts/install-component.sh) before running.

### 2. Start a session

1. In a location and context permitted by the service terms, confirm that the official desktop app is already signed in, then quit it.
2. Select a mode and check the path. For iPhone USB, unlock the phone, trust the Mac and enable Personal Hotspot. Check roaming costs with your carrier.
3. Open the test website and inspect the observed exit. USB mode opens a temporary clean browser profile; do not sign into any account there.
4. Approve only if the result meets your requirements. Guard runs startup checks before launching controlled Claude.
5. If the status turns red, stop interacting with Claude, investigate, then follow the UI to restore or end the session. Stop and quit Claude when finished.

<table>
<tr><td width="50%" align="center"><b>Before launch · review exit</b></td><td width="50%" align="center"><b>On interruption · block and investigate</b></td></tr>
<tr><td><img src="docs/images/approve.png" alt="Review exit" width="420"/></td><td><img src="docs/images/cut.png" alt="Blocked session" width="420"/></td></tr>
</table>

## Limitations

### Scope: only Claude Desktop launched through Guard

| Scenario | Scope |
| --- | --- |
| Desktop chat, built-in browser, Code, built-in terminal and commands inheriting the restricted identity | Primary target; some historical device testing |
| Local MCP, subagents and Cowork | Depends on process identity and execution location; not all MCP implementations or local VM workloads have been verified |
| Chrome, ego (Egolet), Safari, other external browsers and Claude browser extensions | **Outside the controlled session** |
| Mobile Claude, web login, independently launched desktop app, standalone Terminal / VS Code CLI | **Outside protection** |
| Apps opened by Computer Use or AppleScript, system services, simulators | May retain their own network; inheritance is not guaranteed |

> [!WARNING]
> **Do not sign in to or use Claude in Chrome, ego (Egolet), other external browsers, browser extensions or the mobile app during a controlled session. Do not sign in through the temporary test browser.** OAuth, SSO, reauthentication and account history can leave the controlled process boundary. If sign-in is required, stop protection and use a normal environment permitted by the service terms. Disable Claude auto-launch and close other Claude tabs and extensions.

Service-address blocking is a best-effort additional layer, not browser isolation. Shared CDNs, external proxies and uncovered addresses may bypass it. Historical blocking of ego does not establish protection for Chrome or every browser.

### Network and security boundaries

- Physical link loss and an unchanged interface with a new public IP are different events. The daemon schedules checks at 250 ms and nominal exit checks around every 5 seconds; these are not hard real-time blocking limits.
- Mobile carriers often rotate among several exit IPs per connection. Guard samples several rounds during the check and only allows approving the group when every exit belongs to the same carrier and region. A new IP outside the group always blocks; you decide whether to add it (offered only for the same carrier and region).
- Requests may leave before a change to an unapproved IP is detected. Since 0.9.1, Guard attempts to block after roughly 60 seconds of consecutive unreadable exit checks; actual timing can be longer.
- PF tampering, network/DNS extensions, unregistered local proxies, shared CDNs and exempt processes can create gaps.
- Strict DNS affects system resolution and is restored for other apps on disconnection. IPv6, UDP, QUIC, private networks and some direct connections may be unavailable.
- Guard does not control system notifications, certificate checks, external apps, or IP/location information in screenshots and files. It does not conceal device fingerprints, identity or account history.
- After UI failure, the daemon may retain protection. A reopened UI can identify and end an orphaned session, but cannot fully reattach it. If the original USB relay port cannot be restored, restart Claude.
- Approved IPs and session state are stored locally. Masking addresses in the UI does not mean system files or diagnostic data contain no IPs; redact before sharing.

Read [detailed boundaries](BOUNDARIES.md) (Chinese). No promise of zero leakage, fixed exit, subscription availability, account safety or mobile-data costs.

## Verification

**Implemented does not mean release-verified.** Current source is 0.9.3. Its main USB and hotspot flows were tested on a local Singapore mobile line; other evidence is mainly from earlier versions.

| Scenario | Evidence |
| --- | --- |
| Basic USB and hotspot protection | 0.9.3 on device: check, approve, start and stop passed |
| Basic system VPN protection | Historical device testing; not repeated since 0.9.2 |
| USB chat, Code, built-in browser and selected commands | Historical device testing; about 2 hours of continuous 0.9.3 USB use |
| 0.9.3 approval of a rotating exit group | 0.9.3 on device: 2 rotating exits approved, USB site window and start self-test passed |
| 0.9.3 user decision on a new exit outside the group | Implemented; not yet seen on device |
| Cleanup after stop, return to normal mode | 0.9.3 on device (leftover protected processes are ended before rules are removed) |
| USB disconnect/recovery (pause-then-release since 0.9.1) | 0.9.3 on device: cut within about 1 s of unplugging; after replugging, check, pause, self-test and release passed, exit still in the approved group. Full 0.9.3 capture pending |
| Old relay port, orphan cleanup, install rollback, component build check | Upgrade and build check exercised in repeated installs; rest pending |
| Real exit change, sleep/wake, reboot, extended runs, native IPv6 | Not fully verified |
| Real cross-border roaming, other carriers and plans | Not verified; no Singapore exit guarantee |

### Claude subscriptions

| Plan | Validation scope |
| --- | --- |
| Pro | Author's regular subscription; historical records cover signed-in desktop sessions. 0.9.3 cross-border roaming validation is pending |
| Max / Ultra | Not specifically tested; compatibility not guaranteed |
| Free / Team / Enterprise and others | Not specifically tested; compatibility not guaranteed |

Guard does not provide subscription-specific account protection, **including Pro**. Short-term testing only describes observed network behavior under the tested conditions; it cannot establish account safety. Do not violate supported-region rules or terms for testing.

[Historical verification](VERIFICATION.md) · [Reproducible acceptance tests](ACCEPTANCE.md) (Chinese).

## FAQ

<details>
<summary>Does a Singapore IP prove that use is allowed or safe?</summary>

No. It is an observation about the network exit, not proof of identity, eligibility or an account-risk assessment. Carriers may change routes and providers may use other signals.
</details>

<details>
<summary>Why does Guard approve a group of IPs?</summary>

Mobile networks often use several exit IPs at once; two connections may show different addresses. Approving a single IP would make launch and recovery fail repeatedly. Guard samples the line, confirms every exit shares one carrier and region, and approves that group. New IPs outside it are never allowed automatically.
</details>

<details>
<summary>Can USB mode coexist with a Mac VPN?</summary>

One system-wide VPN was tested historically. Other VPNs, transparent proxies and DNS extensions can conflict. If checks fail, stop rather than bypassing checks.
</details>

<details>
<summary>What if the UI crashes or recovery fails?</summary>

Follow the displayed reason. Recovery requires checking again. If the original relay port is unavailable or the UI finds an orphaned session, end it and restart. Do not keep using Claude if protection cannot be confirmed.
</details>

<details>
<summary>Does Guard upload data?</summary>

The project provides no proprietary relay server or telemetry service. Exit checks contact public services such as Cloudflare, AWS checkip, ipify and icanhazip. The optional test website and Claude service probe also send requests to their respective providers, which can see the source IP. See the source and third-party policies.
</details>

## Update and uninstall

Stop the session, quit Guard and Claude, then run from the source directory:

```bash
git pull --ff-only
./install.sh
```

Uninstall:

```bash
./uninstall.sh
```

Since 0.9.1, Guard includes rollback and partial interrupted-install recovery, not recovery from every system failure. If interrupted or versions disagree, inspect the state and reinstall. Do not launch strict mode until the component is confirmed ready.

## Documentation

| Document | Content |
| --- | --- |
| [BOUNDARIES.md](BOUNDARIES.md) | Known limitations |
| [ARCHITECTURE_USB.md](ARCHITECTURE_USB.md) | Technical implementation |
| [VERIFICATION.md](VERIFICATION.md) | Versioned test evidence |
| [ACCEPTANCE.md](ACCEPTANCE.md) | Acceptance tests |

## License and feedback

Report issues via [GitHub Issues](https://github.com/z3Ra1n/claude-network-guard/issues) with the Guard version, macOS version, mode and redacted logs. PRs and stars are welcome.

[MIT License](LICENSE), provided as is. Claude is a trademark of Anthropic. This independent project is not affiliated with or endorsed by Anthropic, NTU, NUS or any carrier.
