# builds

Public build runners for doimty's private repositories. Public repos get unlimited GitHub-hosted macOS minutes; the sources stay private.

- Each private repo has its own **read-only deploy key**; the private half is stored here as an Actions secret (`<REPO>_DEPLOY_KEY`). No personal token is stored.
- Builds are **manual only** (`workflow_dispatch`). Only collaborators can start them; fork pull requests never see the secrets.
- Logs are public, so steps print nothing: every step's output goes to `/tmp/build-logs/build.log`, which ships only inside the encrypted artifact (compiler warnings quote source lines).
- Artifacts are **encrypted with age** to two recipients before upload (`AGE_RECIPIENT` Hark, `AGE_RECIPIENT_DOME` Dome); anyone can download the file but only those two private keys can open it. Artifacts expire after 3 days; releases are published in each project's own repo.

| Workflow | Repo | Output |
| --- | --- | --- |
| `mise.yml` | doimty/Mise | roothide (arm64e) + rootless (arm64) debs |
| `dopamine.yml` | doimty/Dopamine-doimty | roothide tipa + ipa (legacy 3.0.12 isolation line, port of its codemagic.yaml) |
| `minisroot.yml` | doimty/MinisRoot | rootless + roothide debs, TrollStore IPA (port of its codemagic.yaml, Xcode 26.2 on macos-26) |
| `insulation.yml` | doimty/insulation | roothide (arm64e) + rootless (arm64) debs (port of its codemagic.yaml) |
| `libhooker.yml` | doimty/libhooker-roothide | libhooker + Configurator roothide debs (port of its codemagic.yaml, tests/diagnostics trimmed) |
| `dppp-ios.yml` | doimty/DPPP | SwiftPM tests + unsigned IPA (ios/, Xcode 26.3 on macos-15) |
| `dppp-pc.yml` | doimty/DPPP | DPPP.exe (pc/, PyInstaller onefile with webui, windows-latest) |
| `urlschemeguard.yml` | doimty/URLSchemeGuard | input `runner` (macos-15 / macos-15-intel), Xcode 16.4, roothide Theos 34f8cfe, system SDK; roothide arm64e deb (ABI/Mach-O gates) + rootless arm64 deb |
| `lingling.yml` | doimty/LingLing | 灵灵表情包 unsigned IPA (iOS 15, macos-15) |
| `glyph.yml` | doimty/Glyph | roothide arm64e deb + TrollFools Glyph.dylib (macos-15, Xcode 16.4, roothide Theos 34f8cfe) |
| `prism.yml` | doimty/Prism | roothide arm64e + rootless arm64 debs + TrollFools Prism.dylib (macos-15, Xcode 16.4, roothide Theos 34f8cfe) |
| `linglingfont.yml` | doimty/LingLingFont | 灵灵字体 unsigned IPA (iOS 15, macos-15；产物加密给本地 LLF 收件人) |
| `promotion.yml` | doimty/ProMotion-120Hz | roothide (arm64e) + rootless (arm64) debs, replayd module included (input `runner` macos-15 / macos-15-intel; port of its release-build.yml: Xcode 16.4 / iOS 18.5 SDK, roothide Theos 88506b2, host tests + package gates) |

Start a build: Actions → choose the workflow → Run workflow → enter the branch, tag or commit.
