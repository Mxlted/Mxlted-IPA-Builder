# Mxlted IPA Builder

Preview one or more DEB packages against a decrypted IPA, then build the unsigned IPA with GitHub Actions.

## Features

- Supports `.dylib`, `.framework`, and `.bundle` payloads from multiple DEBs. The report lists each package's contributions and skipped files.
- Preserves app identifiers, versions, architecture slices, and extensions.
- Detects filename conflicts before injection, warns about higher iOS deployment targets, and checks embedded Apple Watch components for watchOS compatibility.
- Verifies optional input checksums, checks the resulting IPA, and includes its SHA-256 in the signing artifact.
- Optional latest Cercube download and custom output filename.

## Preview local files

From the repository directory, use Python 3.12 on Windows, macOS, or Linux. Repeat `--deb` for each additional package.

```sh
python -m pip install -r requirements-preview.txt
python scripts/preview_ipa.py --ipa "My App.ipa" --deb Tweak.deb --deb Helper.deb
```

The preview shows the destination of each payload, skipped files, minimum iOS differences, and support frameworks Cyan may add. It reads local files in a temporary directory. Add `--json` for the full report and input hashes. To check previously recorded hashes, pass `--ipa-sha256 HASH` and repeat `--deb-sha256 HASH` in DEB order. Use `-` to skip an earlier DEB.

## GitHub Actions inputs

Open **Actions → Build injected IPA → Run workflow**. Use the form for public HTTPS links. For signed or private links, leave the corresponding field blank and set its repository Actions secret.

| Source | Actions secret |
| --- | --- |
| IPA | `IPA_DOWNLOAD_URL` |
| Primary DEB | `DEB_DOWNLOAD_URL` |
| Additional DEBs, in order, separated by whitespace | `EXTRA_DEB_DOWNLOAD_URLS` |

**Use latest Cercube** replaces only the primary DEB. The optional DEB checksum field follows the same order, with the primary first. For example, `- HASH` pins only the second package. Trailing unpinned packages can be left out. A checksum mismatch or a conflicting payload name stops the build before injection.

The **Injected-IPA** artifact contains the IPA and its checksum. **Build-report** contains the per-package inventory and warnings. The artifacts inherit the repository's visibility. Sign the IPA and its nested code before testing on a device.

Powered by [Cyan](https://github.com/asdfzxcvbn/pyzule-rw), pinned in `requirements-build.txt`.

Licensed under [MIT](LICENSE). Third-party dependencies and supplied apps or tweaks retain their own licenses.
