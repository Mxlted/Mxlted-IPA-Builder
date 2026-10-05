# Mxlted IPA Builder

Inject a DEB tweak into a decrypted IPA using GitHub Actions.

## Features

- Supports `.dylib`, `.framework`, and `.bundle` payloads.
- Preserves app identifiers, versions, architecture slices, and extensions.
- Verifies injection and includes a checksum and build report.
- Optional latest Cercube download and custom output filename.

Powered by [Cyan](https://github.com/asdfzxcvbn/pyzule-rw), pinned in `requirements-build.txt`.

Licensed under [MIT](LICENSE). Third-party dependencies and supplied apps or tweaks retain their own licenses.
