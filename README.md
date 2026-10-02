# Mxlted IPA Builder

Inject a DEB tweak into a decrypted IPA using GitHub Actions.

## Features

- Supports `.dylib`, `.framework`, and `.bundle` payloads.
- Preserves app identifiers, versions, architecture slices, and extensions.
- Verifies injection and includes a checksum and build report.
- Optional latest Cercube download and custom output filename.

## Build your IPA

1. Open **Actions → Build injected IPA → Run workflow**.
2. Enter your download links and select any optional settings below.
3. Run the workflow and download **Injected-IPA-…** from **Artifacts**.
4. Extract the ZIP and sign the IPA with your preferred tool or service.

| Option | Description |
| --- | --- |
| **IPA download link** | Direct HTTPS link to a decrypted IPA. |
| **DEB download link** | Direct HTTPS link to a tweak package. |
| **Use latest Cercube** | Downloads from [Cercube's latest endpoint](https://apt.cercube.com/download/rootful/latest), overriding the DEB link. |
| **Output IPA filename** | Optional name, with or without `.ipa`. Blank uses `Injected-unsigned.ipa`. |

Powered by [Cyan](https://github.com/asdfzxcvbn/pyzule-rw), pinned in `requirements-build.txt`.

Licensed under [MIT](LICENSE). Third-party dependencies and supplied apps or tweaks retain their own licenses.
