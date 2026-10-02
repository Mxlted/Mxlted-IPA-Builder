# Mxlted IPA Builder

Inject a DEB tweak into a decrypted IPA, then sign and install it with your existing SignTools service.

1. Open **[Actions → Build injected IPA](https://github.com/Mxlted/Mxlted-IPA-Builder/actions/workflows/build-ipa.yml)** and click **Run workflow**.
2. Paste your **IPA download link** and **DEB download link**. Use direct HTTPS links that download files without a login.
3. Optionally check **Use latest Cercube**. This overrides the DEB link and uses [Cercube's latest download](https://apt.cercube.com/download/rootful/latest).
4. Optionally enter an **Output IPA filename** (with or without `.ipa`). Leave it blank to use **Injected-unsigned.ipa**.
5. Run the workflow. When it finishes, download **SignTools-IPA-…** under **Artifacts**.
6. Extract that ZIP and upload the IPA to SignTools for signing and installation.

A successful build means the libraries and supported resources were injected and verified. It does **not** guarantee that the tweak works with your selected app. No Apple credentials or signing certificates are needed here.

The builder preserves app identity, architecture slices, and extensions. It injects `.dylib` and `.framework` libraries into `Frameworks`, and `.bundle` resources into the app root. Other DEB files are skipped and listed in the report; package scripts and system services are never installed or run. Archive links, unsafe paths, and malformed inputs are rejected.

For failures or compatibility warnings, open the run's logs and **Build-report-…** artifact. The report includes input/output hashes, skipped files, and binary metadata. Dependency resolution, OS support, signing, and device behavior require separate testing.

For maintainers: the Cercube endpoint is marked near the top of `scripts/build_ipa.py`; replace it there and update the link above if it moves. Cyan is pinned in `requirements-build.txt`. Run `python -m unittest discover -s tests -v` for regression tests. **Validate builder** also runs `python tests/smoke_macos.py` with the pinned injector on macOS. Third-party components retain their own licenses.
