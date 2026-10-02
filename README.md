# Mxlted IPA Builder

A general **decrypted IPA + deb/dylib injector** running in GitHub Actions. Download the resulting IPA, then upload it to your existing SignTools service for signing.

The goal is **verified injection**, independently of whether the tweak works with the chosen app. It is not specific to YouTube or Cercube. App-specific compatibility fixes can be added later.

## Run it

1. Push this folder to a GitHub repository, including `.github`, `scripts`, `tests`, `builder.json`, and `requirements-build.txt`. The workflow must be on the default branch to appear in Actions.
2. Open **Actions → Build injected IPA → Run workflow**.
3. Enter a direct HTTPS download link to your decrypted IPA in `ipa_url`.
4. Enter a direct deb URL in `tweak_url`, or a repository file path in `tweak_path`, such as `tweaks/MyTweak.deb`.
5. Leave `validation_mode` set to **report** for general injection. App extensions are preserved by default.
6. Download **SignTools-IPA-…** after the run. Unzip GitHub's artifact wrapper to get **`Injected-unsigned.ipa`**.
7. Upload the IPA to SignTools, select your signing profile, and sign/install. The tweak is already injected.

There is **no automatically selected tweak**. The original `com.cercube.ios_6.3.0_iphoneos-arm.deb` is an optional local example and is not committed. To use it through a repository path, upload the deb first and enter its filename in `tweak_path`; alternatively supply its download URL. The general builder tests do not require it.

**For Cercube**, set `tweak_url` to [the rootful latest download](https://apt.cercube.com/download/rootful/latest):

```text
https://apt.cercube.com/download/rootful/latest
```

If the download endpoint changes, replace this URL here and in the comment above `tweak_url` in `.github/workflows/build-ipa.yml`, then use the replacement URL for future runs. This is a rolling `latest` link, so do not use the old local 6.3.0 package's SHA-256 unless it matches the downloaded file. Leave `tweak_sha256` blank or supply the expected hash of the current download. The build report records the actual downloaded hash.

For a private IPA link, create an Actions repository secret named **`IPA_URL`** and leave `ipa_url` blank. Workflow input fields are not secrets. URLs are masked in build output and omitted from reports, but values entered as workflow inputs still exist in GitHub's workflow event. Links must return files, not HTML or a login screen. Apple credentials and signing certificates stay in SignTools.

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

The builder preserves the bundle ID, app version, minimum-OS metadata, and architecture slices. The combined OS requirement is reported without changing the app's declared minimum. Extensions, Watch content, and App Clips are kept unless you enable `remove_extensions`.

`expected_app_version` and expected SHA-256 values are explicit input constraints; mismatches always fail when you supply them, even in report mode.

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

## Inputs

| Input | Meaning |
| --- | --- |
| `ipa_url` | Direct decrypted IPA HTTPS URL; blank uses the `IPA_URL` secret. |
| `tweak_url` | Direct deb URL, overriding `tweak_path`. A URL ending in `.dylib` also works. |
| `tweak_path` | Repository-relative deb/dylib path. No default. |
| `ipa_sha256` / `tweak_sha256` | Optional expected file hashes. |
| `expected_app_version` | Optional exact `CFBundleShortVersionString` input constraint. |
| `target_ios` | Optional device OS version for compatibility checks. |
| `validation_mode` | `report` by default; `strict` blocks on compatibility findings. |
| `remove_extensions` | Off by default. Removes extensions, Watch content, and App Clips when enabled. |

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

Local validation passed **26 tests**, Python lint, and actionlint. Generic pipeline tests use a simulated injector to exercise reporting and failure behavior; they do not claim native injection ran locally. The **Validate builder** workflow separately compiles a generic app and dylib on macOS, wraps the dylib/resources in a generated deb, and exercises actual Cyan injection. It does not depend on Cercube.

Local validation was performed on Windows without a user-supplied IPA. Check the repository's **Validate builder** Actions run for native macOS packaging results. SignTools signing and device launch remain separate manual tests.

```sh
python -m unittest discover -s tests -v
```

The zstd test skips if `zstandard` is absent; Actions installs it. On macOS, install `requirements-build.txt`, then run `python tests/smoke_macos.py` for the native packaging test.

The optional example inspection remains in [cercube-package.json](docs/cercube-package.json), with source research in [RESEARCH.md](docs/RESEARCH.md). It imposes no app-specific requirements on the injector. Third-party components retain their own licenses.
