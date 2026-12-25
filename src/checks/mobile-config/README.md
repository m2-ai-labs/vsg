# mobile-config

Looks for risky settings in an Expo (React Native) mobile app.

## What it finds

- Over-the-air updates that are not signed, so the app cannot tell a genuine update from a fake one.
- Unencrypted (`http://`) connections allowed on Android or iPhone.
- Permissions with high risk, such as reading text messages.
- Notes on links that can open your app.
- If you name a built Android app file, what MobSF, an outside app scanner, rates High.

## When it runs

Only with `--extended`, at Quick level and up, for Expo or React Native projects. MobSF needs Docker (a tool that runs programs in a sealed box) and `mobile.apk` in `vsg.config.json`. Without them it is skipped.

## What leaves your computer

The settings checks send nothing. MobSF runs in a container on your computer that VSG does not cut off from the network, and Docker downloads its image on first use. What MobSF itself sends cannot be told from what this project records about the tool. With `--offline` MobSF is not run, and if you set `mobile.apk` the result is `degraded`.

## Limits

- It reads Expo settings files. Hand-edited native Android and iPhone project files are not read.
- Settings written as code are read as text, so values worked out while running are missed.
- It does not check how your app code stores data or handles sign-in.
- iPhone app files are not scanned.
- Its findings are warnings and never block.
