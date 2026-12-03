# Appa Alpha 1 for Android

Riely Dionne and the JIMNET team · December 3, 2026

This native Android preview contains Explore, a local passage library and a public HTTPS browser. The APK contains the reviewed Java source compiled for this build. It does not reuse the unsigned DEX from the earlier development bundle.

## Use the app

1. In Explore, enter a topic such as `solar eclipse`. Choose the Wikipedia catalogue or research abstracts from Crossref. Search requests go only to the catalogue you select.
2. Open **Source choices** to choose 1–12 pages. Three is the default. Include comma-separated subjects such as `solar corona, eclipse photography`. Exclude unwanted terms. Require any or every included topic. Apply locally or run a search. No unrelated results fill empty slots. All results remain visible for manual choices.
3. Read the selected excerpts. Wikipedia contributes bounded article introductions. Crossref contributes publisher-supplied abstracts. Results link to their originals. There is no external AI synthesis. Twelve pages can come from one publisher.
4. Open **Web**. Ordinary words in its address bar search Appa Explore. An HTTPS address opens in the current tab. The site identity below the address field comes from the loaded page. The menu includes tabs, back, forward, find, bookmarks and passage capture. Up to eight tabs share a local WebView profile.
5. Save an Explore excerpt, bookmark a page, or select ordinary text on a loaded site and choose **Save passage**. In Saved, compare two passages, add notes and export to a text document you choose. The library holds up to 160 items. The text export contains your links, notes and selected words. Keep it private.
6. Open the details menu at the bottom for the current engine, list availability and browsing data controls. Android Settings can clear all app data. New Android and Windows or Linux profiles do not sync.

## Install and replace

The signed universal APK requires Android 9 (API 28) or later and an enabled Chromium-based Android System WebView provider. Keep Android and the provider patched. The APK does not bundle Chromium. Package ID `dev.jimnet.appa`, version code `50002`, version `0.5.0-alpha.1+explore.1`, target API 36.

Open the APK with your file manager. Android may request permission for that source to install apps. Revoke that permission afterward if desired. Play Protect or a device administrator can restrict sideloading. No root or account is required. Keep the older development package installed if it has data you need. This separate app ID does not overwrite or migrate its library.

Appa has no app updater. A manual replacement must use the same signing credential and satisfy Android's version rules to update this app in place. Export important passages before replacing the app or changing signing identities. A text export is readable content and cannot currently be imported as an Android library.

The APK uses Android signature scheme v3 and a locally generated 3072-bit development key. The public certificate subject is **CN=Appa Android Local Preview, OU=Development**. It is not a verified publisher or Play signing identity. The private signing material is excluded from the app, source and ZIP. Keep the signing credential separately and back it up securely before distributing to users you intend to update.

Certificate SHA-256 `903f020461962f8cde50f549d4e5c7a3878caec8581d4e10d16817817c907e8f`

## Protection and limits

The activity requests only Internet permission. Android app backup is disabled. The manifest excludes local data from cloud backup and device transfer. WebView debugging, file access, content access, cleartext traffic, mixed content, automatic windows, third-party cookies and geolocation grants are disabled. System certificate validation stays enabled. The app does not give websites a JavaScript-to-native interface. It requests Android Safe Browsing and cancels a hit when the provider reports one. Support and coverage depend on the device's WebView implementation.

Web navigation checks public HTTPS addresses on port 443 against local exact URL, ad host and phishing host lists. The network callbacks it receives, including service-worker callbacks, also preflight resolver answers against address restrictions and the available threat IP list. WebView owns the final connection. Its API cannot attest the actual peer or expose every redirect, WebSocket or internal request. These checks do not implement desktop's authenticated network proxy or inspection of every byte. Appa does not intercept other apps' Internet traffic.

The verified URL list ages out after 72 hours and affected web browsing waits for fresh records. Phishing host records expire after 72 hours, and IP records after seven days. The fixed AdAway list includes 6,540 hosts. Records are finite and can be wrong. Appa refreshes data in the background while running and caches it inside the app. Its fixed public list endpoints receive refresh requests without your visited URLs. Platform Safe Browsing and DNS follow the device configuration. See [list provenance and terms](assets/rules/SOURCES.txt).

The Android preview does not implement desktop Defender download inspection. Website downloads, camera, microphone, location, file uploads and external scheme launches are unavailable. Some sites, embedded media and authentication popups require these features. First-party cookies can persist. Tabs and unsent forms do not restore after process termination. The app has no cross-device library import, general-purpose web crawler, Appa private-folder connectors or external model backend.

## Build from this project

Install Python 3, JDK 17, Android platform API 36 and Google Build Tools 36.0.0. Point `JAVA_HOME` and `ANDROID_SDK_ROOT` at those local installations. Run from this directory:

```shell
python -I -B build.py --out ../appa-android-build
```

The output directory must be new. The default build creates an unsigned APK. To sign your own APK supply `APPA_KEYSTORE`, `APPA_KEY_ALIAS` and `APPA_KEYSTORE_PASS` in your build environment. Keep the keystore outside this tree. Android's signature identity for your APK will be your own. The build script invokes the local SDK tools and JDK directly and does not download dependencies. Use the SDK's apksigner verify command to inspect the final APK and certificate.

[Android WebView management](https://developer.android.com/develop/ui/views/layout/webapps/managing-webview) · [APK signing](https://developer.android.com/studio/publish/app-signing) · [MediaWiki search API](https://www.mediawiki.org/wiki/API:Search) · [Crossref metadata](https://www.crossref.org/documentation/retrieve-metadata/rest-api/)

Artwork is from the supplied Appa project, credited to Riely. The source is supplied for the owner build. No new project license grant is added.
