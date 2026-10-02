# Injection and signing research

Researched October 1, 2026. Primary sources and the exact supplied package were used. No supported YouTube version for this exact Cercube 6.3.0 build was established, and no such version is assumed by the workflow.

Scope clarification: this is now a general injector. Injection verification is mandatory; runtime compatibility findings are report-only by default, with an optional strict mode. Cercube is solely an optional example. The README describes the current defaults.

## Choice of injection engine

[Cyan / pyzule-rw](https://github.com/asdfzxcvbn/pyzule-rw) supports deb, dylib, framework, and resource injection, plus common hook-library dependencies. Its published instructions cover automated environments. We inspected commit `740d3716dcd98c20c000f12cdb88f1f0b2a533a4` directly, including `main_executable.py`, `executable.py`, and archive handling. This pin packages native tools and dependency frameworks together; builds do not follow `main`.

The [injection implementation](https://github.com/asdfzxcvbn/pyzule-rw/blob/740d3716dcd98c20c000f12cdb88f1f0b2a533a4/cyan/tbhtypes/main_executable.py) inserts weak load commands. Some subprocesses in that revision do not enforce their exit status. Consequently, this project's wrapper independently verifies expected loads, Frameworks runpaths, injected files, resources, and retained app entitlements. It passes safely extracted assets rather than allowing upstream to extract arbitrary deb members. A missing injected library is a build failure. Other unresolved dependencies are compatibility warnings by default, or errors in strict mode.

[Azule](https://github.com/mpelteshki/Azule) is an older alternative whose repository is archived. We chose Cyan's explicit dependency handling and inspected implementation rather than chaining several injectors or downloading an unpinned latest executable.

## Hook libraries are dependencies, not jailbreak substitutes

The [ElleKit project](https://github.com/tealbathingsuit/ellekit) provides Objective-C and C hooking APIs and Substrate/libhooker compatibility. Cyan carries a jailed compatibility build inside `CydiaSubstrate.framework` (its included Info.plist reports ElleKit 1.1.3). This is different from installing the entire jailbreak package into an IPA.

That framework is only useful when the tweak needs the supported APIs. Arbitrary memory patching, privileged services, private filesystem locations, and incompatible app hooks can still fail in a signed app sandbox. A framework name being present is not evidence that a tweak's behavior is compatible with ordinary signing.

## Cercube findings

The [author's site](https://cercube.com/) explicitly recommends obtaining the deb and injecting it, and provides sideloading-related sources. The supplied package has an ordinary arm64 slice, an iOS-device build command with minimum version 15.0, an app filter for `com.google.ios.youtube`, one dylib, and one resource bundle. Its static linked dependencies are Apple libraries/frameworks. See [cercube-package.json](cercube-package.json).

The absolute `/Library/MobileSubstrate/.../Cercube.dylib` string is its **LC_ID_DYLIB install name**, not a missing LC_LOAD_DYLIB dependency. Treating those as identical would incorrectly reject a viable injection. It also has runtime strings referring to keychain classes and `@rpath/libroot.dylib`; the latter is not a load command. Static strings cannot establish whether a path is required, optional, or a jailbreak-only branch. This is one reason device launch remains unverified.

The practical inference is that this package has a plausible app-injection layout. It is not proof of compatibility with every YouTube release or signing profile. No binary entitlement bypass, receipt bypass, anti-detection patch, or generic sideload spoofer has been added.

## SignTools handoff

[SignTools](https://github.com/SignTools/SignTools) already supports uploading unsigned apps and injecting tweaks during signing. We inspected the official [SignTools-CI signing script](https://github.com/SignTools/SignTools-CI/blob/8790863e64148768be9e8320c361411580d52554/sign.py), commit `8790863e64148768be9e8320c361411580d52554`. It enumerates nested dylibs/frameworks and app components, reads old entitlements, and remaps identifiers during signing. That informed the choice to preserve readable app entitlement blobs and place injected libraries under `Frameworks`.

Actual signing is left to the user's existing service, whose installed revision and configuration were not inspected. The [SignTools FAQ](https://github.com/SignTools/SignTools/blob/master/FAQ.md) distinguishes certificate/profile types and warns that invalid signing or entitlements can cause runtime malfunction. Apple's [Ad Hoc profile instructions](https://developer.apple.com/help/account/provisioning-profiles/create-an-ad-hoc-provisioning-profile/) require a matching App ID, distribution certificate, and registered devices. A certificate by itself is insufficient.

## Limits of the static checks

- A zero encryption identifier is necessary for this pipeline, but does not prove that previously encrypted bytes were actually decrypted correctly.
- Matching arm64, install names, and runpaths does not prove imported symbols, Objective-C selectors, initialization order, or hook behavior.
- Apple frameworks and a conservative set of system libraries are assumed to exist in the device's dyld cache. Exact symbol/OS availability is not simulated.
- `dlopen`, absolute resource lookups, app-group containers, keychain rules, receipt assumptions, and network-side checks are runtime concerns.
- Deb package scripts are not run. Package-manager dependencies are recorded but not automatically installed. Dylibs/frameworks and bundles are injected; remaining files are preserved in a nested data ZIP for future app-specific handling.
- Signing and device behavior cannot be tested from this Windows workspace without a base IPA, macOS execution, and the user's signing/device environment.

## Workflow references

GitHub's [manual workflow documentation](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow) informed the dispatch interface; its [script-injection guidance](https://docs.github.com/en/actions/concepts/security/script-injections) informed passing inputs through environment variables instead of interpolating them into shell code. Action references were resolved to exact commits. Artifact uploads use [upload-artifact](https://github.com/actions/upload-artifact), with short retention and no public release publishing.
