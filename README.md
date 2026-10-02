# Mxlted IPA Builder

### Build a tweaked IPA from two download links.

A general-purpose builder that injects a DEB tweak into a decrypted iOS app. Run it through GitHub Actions, download your IPA, and sign it with your preferred app, desktop tool, or online service.

**No local build setup · Optional Cercube shortcut · Custom output filename**

## What you can do

- **Bring your own app and tweak.** Supply direct download links to a decrypted IPA and a DEB package.
- **Build in your browser.** GitHub Actions handles downloading, injection, and packaging on a macOS runner.
- **Use the latest Cercube in one click.** An optional checkbox fills in the tweak source for you.
- **Choose your download filename.** Give the output IPA a name, or keep the default.
- **Keep your app's identity and components.** The builder preserves its identifiers, version, architecture slices, and extensions.
- **Review the result.** Each build verifies injection and provides a checksum and diagnostic report.

## Before you start

You need a copy of this repository with GitHub Actions enabled, plus:

- A **decrypted IPA**: the iOS app you want to modify. An encrypted App Store download cannot be used directly.
- A **DEB package**: the tweak you want to inject, unless you use the Cercube option.
- **Direct HTTPS download links** for those files. Each link must return the file itself without a login or download-page interaction.

You will also need a signing tool or service to sign and install the finished IPA. The builder does not need your Apple account, signing certificates, or provisioning profiles.

## Build your IPA

1. In your copy of the repository, open **Actions → Build injected IPA → Run workflow**.
2. Fill in the options below, then click **Run workflow**.
3. Open the completed run and download **Injected-IPA-…** from **Artifacts**.
4. Extract the downloaded ZIP. Your IPA and `SHA256SUMS.txt` are inside.
5. Import the IPA into your preferred signing tool or service, then follow its signing and installation instructions.

| Option | What to enter |
| --- | --- |
| **IPA download link** | A direct HTTPS link to your decrypted app. |
| **DEB download link** | A direct HTTPS link to your tweak package. |
| **Use latest Cercube** | Optional. Downloads from [Cercube's latest endpoint](https://apt.cercube.com/download/rootful/latest) and overrides the DEB link. |
| **Output IPA filename** | Optional. Enter a name with or without `.ipa`. Blank uses `Injected-unsigned.ipa`. This names the file, not the installed app. |

## What a successful build means

The tweak libraries and supported resources were injected and verified, and the IPA is ready for signing. **Successful injection does not guarantee that a tweak works with your chosen app or iOS version.**

The builder supports `.dylib` libraries, `.framework` libraries, and `.bundle` resources inside DEB packages. Other files are skipped and listed in the report. Package installation scripts and jailbreak system services are not run.

The output still needs to be signed. Choose a signing tool that can sign the app and its nested libraries, frameworks, and extensions.

## Need help with a build?

- **The run failed:** open the failed step for the error. Check that your links are direct and still valid, and that the IPA is decrypted.
- **The run has warnings:** download **Build-report-…** for details, including skipped files and binary information. Compatibility warnings can accompany a successfully injected IPA.
- **The app will not install or the tweak does not work:** check your signing setup and the tweak's app/iOS requirements. Injection, signing, and runtime compatibility are separate steps.

Build artifacts are retained for **7 days**, so download your result before they expire.

## Built with

Injection uses [Cyan](https://github.com/asdfzxcvbn/pyzule-rw), pinned to a specific revision for repeatable builds. Archive safety checks and output verification wrap the injection process. Third-party components retain their own licenses.

<details>
<summary>Development and validation</summary>

Run `python -m unittest discover -s tests -v` for regression tests. The **Validate builder** workflow also runs a native macOS smoke test with the pinned injector; it does not test signing or device behavior.

The injector pin is in `requirements-build.txt`. If Cercube's download endpoint changes, replace `CERCUBE_LATEST_URL` near the top of `scripts/build_ipa.py` and update the link above.

</details>
