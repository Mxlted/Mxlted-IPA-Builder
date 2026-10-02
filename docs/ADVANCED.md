# Technical guide

For the three-field workflow, see the [quick start](../README.md).

## What counts as success?

A successful build verifies:

- The main executable is a parseable, unencrypted Mach-O executable.
- Each selected injected library exists in the output.
- Every main executable architecture slice has the expected library load commands and Frameworks runpath.
- The main executable's architecture slices were retained.
- Selected resource files were copied without losing or changing their contents.
- Readable original app entitlements survived injection.
- The output is a valid IPA ZIP with a recorded SHA-256.

The resulting status is **`injection-verified; signing-and-device-test-required`**. Actual injection failures still fail the job and withhold the IPA. Successful injection does not establish runtime compatibility.

## Compatibility is reported separately

| Mode | Behavior |
| --- | --- |
| **report** — default | Produce the IPA even when compatibility checks find a filter mismatch, unresolved dependency, unsupported architecture/platform, encrypted retained component, or newer OS requirement. Record findings in `build-report.json`. |
| **strict** — optional | Stop on compatibility findings instead of producing the IPA. |

The dependency audit currently checks ordinary arm64 and records its first failure if incomplete. Other architecture slices are preserved; structural injection checks apply to every main-executable slice. An architecture warning does not mean a tweak can execute on that architecture.

The builder preserves the bundle ID, app version, minimum-OS metadata, and architecture slices. The combined OS requirement is reported without changing the app's declared minimum. Extensions, Watch content, and App Clips are kept unless you set `REMOVE_EXTENSIONS=true` when running the script directly.

`EXPECTED_APP_VERSION` and expected SHA-256 values are explicit input constraints; mismatches always fail when you supply them, even in report mode.

## Package handling and boundaries

The builder extracts deb packages, injects contained **dylibs/frameworks** under the app's `Frameworks`, and copies **`.bundle` resources** to the app root. It uses [Cyan](https://github.com/asdfzxcvbn/pyzule-rw), pinned to commit `740d3716dcd98c20c000f12cdb88f1f0b2a533a4`, including its supported dependency rewriting and common hook-library support.

Package filters do not have to match the chosen app in report mode. They are recorded as diagnostics; libraries are directly injected into the app you chose.

Files without a generic injection destination are preserved inside the IPA as **`DebResources/package-N.zip`**, retaining their relative paths. The report lists them. These are preserved data, **not automatically installed or wired into the app**; an app-specific add-on may need to place them elsewhere. Package-manager scripts, daemons, and system services are never executed or installed.

This is general-purpose, but not literally every possible deb/IPA format. These remain build errors:

- No injectable dylib/framework, malformed binaries, an encrypted main executable, or invalid IPA layout.
- Unsafe archive paths, symlinks/hardlinks, special files, or archive limits being exceeded.
- Conflicting output names, an existing same-named tweak, or framework executable names Cyan cannot handle.
- A native injector failure, such as insufficient header space, missing expected loads/runpaths, or lost resources.

App logic, runtime dependencies, sandbox paths, hooking restrictions, and signing behavior can require later compatibility work. The generic injector does not automatically add an app-specific sideload spoofer.

Supported deb compression: gzip, xz, lzma, bzip2, zstd, and uncompressed tar. Downloads are limited to 2 GiB each; ar members to 512 MiB; expanded archives to 8 GiB each.

## Advanced script settings

These settings are for running `scripts/build_ipa.py` directly on macOS. They are deliberately absent from the simple GitHub Run workflow form.

| Environment variable | Meaning |
| --- | --- |
| `IPA_URL` | Decrypted IPA HTTPS download link. |
| `TWEAK_URL` | DEB/dylib HTTPS download link. |
| `USE_LATEST_CERCUBE` | `true` selects the latest Cercube endpoint and overrides other tweak inputs; default `false`. |
| `TWEAK_PATH` | Repository-relative package path when neither Cercube nor a download URL is selected. |
| `IPA_SHA256` / `TWEAK_SHA256` | Optional expected hashes; omitted for normal workflow runs. |
| `EXPECTED_APP_VERSION` | Optional exact app version constraint. |
| `TARGET_IOS` | Optional device OS version for compatibility checks. |
| `VALIDATION_MODE` | `report` by default; `strict` blocks on compatibility findings. |
| `REMOVE_EXTENSIONS` | `false` by default; `true` removes extensions, Watch content, and App Clips. |

The simple workflow uses report mode and preserves app extensions and metadata. No package version or hash is hardcoded for Cercube.

## Multiple tweaks or dependencies

Add inputs to `builder.json`:

```json
{
  "extra_tweaks": [
    {"source": "tweaks/Dependency.deb", "kind": "deb"},
    {"source": "https://example.com/Other.dylib", "kind": "dylib"}
  ]
}
```

Each object supports an optional `sha256`. Sources can be repository files or HTTPS downloads. Do not commit private signed URLs. The selected primary tweak is included first; extras are additional packages. Package-manager dependencies are not downloaded automatically.

## SignTools handoff

The output is **not distribution-signed**. Existing signature/entitlement blobs may remain for SignTools to read. SignTools must re-sign nested libraries/frameworks and the app, and supply the correct provisioning profile.

For an Apple Distribution certificate, use an appropriate Ad Hoc provisioning profile including the device and matching the signing identity. Apple's [Ad Hoc guide](https://developer.apple.com/help/account/provisioning-profiles/create-an-ad-hoc-provisioning-profile/) and the [SignTools installation guide](https://github.com/SignTools/SignTools/blob/master/INSTALL.md) explain the setup. A certificate alone is insufficient.

## Reports and validation

Runs produce seven-day IPA/checksum and build-report artifacts. JSON includes input hashes, app/package metadata, filters, injected load commands, binary slices, compatibility warnings, and preserved extra-payload locations.

The test suite covers input selection, packaging, and validation. Run it with the command below. Generic pipeline tests use a simulated injector to exercise reporting and failure behavior; they do not claim native injection ran locally. The **Validate builder** workflow separately compiles a generic app and dylib on macOS, wraps the dylib/resources in a generated deb, and exercises actual Cyan injection. It does not depend on Cercube.

Local validation was performed on Windows without a user-supplied IPA. Check the repository's **Validate builder** Actions run for native macOS packaging results. SignTools signing and device launch remain separate manual tests.

```sh
python -m unittest discover -s tests -v
```

The zstd test skips if `zstandard` is absent; Actions installs it. On macOS, install `requirements-build.txt`, then run `python tests/smoke_macos.py` for the native packaging test.

Third-party components retain their own licenses.
