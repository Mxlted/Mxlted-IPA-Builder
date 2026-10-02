# Mxlted IPA Builder

Add a tweak to an IPA, then sign and install it using your SignTools service.

## Build your IPA

1. Open **[Actions → Build injected IPA](https://github.com/Mxlted/Mxlted-IPA-Builder/actions/workflows/build-ipa.yml)** and click **Run workflow**.
2. Paste your **IPA download link**.
3. Paste your **DEB download link**, or tick **Use latest Cercube** and leave the DEB link blank.
4. Click **Run workflow** and wait for it to finish.
5. Open the finished run and download **SignTools-IPA-…** under **Artifacts**.
6. Extract the downloaded ZIP, then upload **Injected-unsigned.ipa** to SignTools to sign and install.

The IPA must be decrypted. Both links should download the files directly, without requiring a login or opening a download page.

## Using Cercube

Tick **Use latest Cercube** to download whichever Cercube version is currently available from [the latest Cercube source](https://apt.cercube.com/download/rootful/latest). You do not need to find a DEB link yourself. When checked, this option ignores anything entered in the DEB link field.

If that download address ever changes, replace `CERCUBE_LATEST_URL` near the top of `scripts/build_ipa.py` and update the link here. A comment in the script marks the exact place.

## What to expect

The builder checks that the tweak was injected and creates an IPA for signing. Whether the tweak works with your chosen app is a separate matter; app-specific fixes can be added later.

If a run fails, open its failed step to see the error. The **Build-report-…** artifact contains extra details. A successful run may also report compatibility warnings without preventing the download.

The workflow works with general tweak packages. Your Apple account and certificate stay in SignTools.

[Technical details and advanced settings](docs/ADVANCED.md) · [Research notes](docs/RESEARCH.md)
