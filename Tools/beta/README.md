# Closed beta setup

This directory documents the pieces that are intentionally **not** committed:
the telemetry credentials, the fixed beta end date, and the firmware ZIP.

## 1. Telemetry endpoint

Create a Google Sheet and open **Extensions → Apps Script**. Paste:

```javascript
const SECRET = 'replace-with-a-long-random-string';
const SHEET_ID = 'the-spreadsheet-id-from-the-url';

function doPost(e) {
  try {
    const b = JSON.parse(e.postData.contents);
    if (b.token !== SECRET) return ContentService.createTextOutput('forbidden');
    const ss = SpreadsheetApp.getActiveSpreadsheet() || SpreadsheetApp.openById(SHEET_ID);
    const sh = ss.getSheets()[0];
    (b.events || []).forEach(ev => sh.appendRow([
      new Date(), b.install_id, b.app, b.build, b.ios, b.device,
      b.locale, b.firmware, ev.name, JSON.stringify(ev.props || {}), ev.ts
    ]));
    return ContentService.createTextOutput('ok');
  } catch (err) {
    return ContentService.createTextOutput('error: ' + err.message);
  }
}
```

Deploy as **Web app**, execute as **Me**, access **Anyone**. The URL must end in
`/exec`.

Test with:

```sh
curl -sS -L '<URL>' -H 'Content-Type: application/json' \
  -d '{"token":"<SECRET>","install_id":"setup-test","events":[{"name":"setup_test","ts":0,"props":{}}]}'
```

Expected body: `ok`. Do not use `-X POST`; Apps Script redirects and the
redirect target is fetched with GET.

## 2. Local config

Create `Sources/Beta/KGBetaConfig.local.h` (gitignored):

```objc
#pragma once
#define KGBETA_CHANNEL @"closed-beta"
#define KGBETA_EXPIRES @"2026-11-20T23:59:59+09:00"
#define KGBETA_ENDPOINT @"https://script.google.com/macros/s/.../exec"
#define KGBETA_TOKEN @"<SECRET>"
// Optional: Discord message/channel with the firmware ZIP.
#define KGBETA_FIRMWARE_URL @"https://discord.com/channels/.../..."
```

The committed defaults are `KGBETA_CHANNEL = @"public"` and an empty
`KGBETA_EXPIRES`, so a clean checkout (and the public mirror) has no beta
expiry or telemetry. Only the gitignored local header enables the closed beta.

## 3. Firmware ZIP

Build with the existing tool:

```sh
python3 Tools/make-firmware.py \
  --bootstrap Resources/ProcursusBootstrap \
  --sileo Resources/SileoPayload \
  --apt Resources/APTPayload \
  --version 1.0 \
  --output dist/KAGURA-firmware-1.0.zip
```

The ZIP is gitignored. Upload it to Discord (Nitro, >25 MB) or another host and
put the message link in `KGBETA_FIRMWARE_URL`.

## 4. What is collected

- App version/build, iOS version, device model, locale
- Firmware version
- Anonymous install ID (Keychain UUID, no IDFA/IDFV)
- Events: launch, onboarding steps, firmware import, signing import,
  home ready, consent, expiry state, crash summary
- Installed tweak bundle IDs and versions (from dpkg)
- Never: name, Apple ID, typed content, clipboard, location, advertising ID

Consent is required. The onboarding blocks progress without it, and the
Settings guest shows the status plus queue controls.

## 5. Building the beta IPA

The closed-beta IPA currently uses the Debug configuration: the Release build
exits before `main` on device (investigation pending), while the Debug payload
launches correctly with AltStore's bundle-ID suffix. Build with:

```sh
KAGURA_IPA_CONFIG=Debug ./Tools/make-ipa.sh
```

The resulting `dist/KAGURA-1.0.0-beta.1.ipa` is unsigned and is re-signed by
AltStore / SideStore. Do not distribute the Release IPA until the launch issue
is fixed.
