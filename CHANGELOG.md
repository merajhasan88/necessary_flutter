## 0.1.12

- iOS: two build switches leave code out of the plugin, for an app that uses neither feature.
  `NECESSARY_LOCATION=0` leaves out Core Location: `requestLocationPermission()` answers `none`
  without asking, and the location measurements answer `not_enabled`. With `NECESSARY_BIOMETRICS=0`
  the plugin never asks for Face ID or Touch ID: step-up works with the passcode, the biometric factor
  is refused with `STEPUP_NO_BIOMETRIC`, and a biometric key made by an earlier build answers
  `STEPUP_KEY_INVALIDATED` until it is re-enrolled. The README says how to set them.

## 0.1.11

- Android: `accessibility` counts a click an assistive service performs on any of your widgets, whether or
  not the widget tells Android of it: Flutter tells Android of a click only for widgets that send tap
  feedback (Material's ink, switches and checkboxes, Cupertino's buttons), and the plugin also hears of
  every tap and long press a service asks your app for. Each click counts once, however it is told.
- Android: `other_access` names the default SMS app (`sms_app`), whose installer and system flag tell an app
  the person chose from one that made itself the SMS app to read one-time codes.
- `doc/measurements.md` and the integration guide say what the new readings showed on devices, which clicks
  a screen reports, and, in section 7.7, who shows the new readings genuinely.
- The Android collector is version 13.

## 0.1.10

- iOS: `app_identity` says whether the app's main executable is stored encrypted (`executable_encrypted`),
  as Apple stores an app it distributes through the App Store or TestFlight. A copy decrypted and installed
  some other way, and a development, ad hoc or enterprise build, keeps it in the clear.
  `doc/measurements.md` says how to read it.
- Android: `accessibility` names the services that declare themselves tools for users with disabilities
  (`tool_services`, Android 12 and later) and those that can tap and swipe on the screen
  (`gesture_services`), and says whether a service pressed your app's buttons: with the measurement on
  when `start()` runs, the plugin counts the touches on your app's screen (`touches`), those an
  Accessibility service made (`touches_injected`) and the clicks with no touch or key press before them
  (`clicks_without_touch`), over `counted_seconds`, and each scan that carries the measurement starts
  them afresh. Counts only: no position, no screen and no text, and nothing is counted while the
  measurement is off. `doc/measurements.md` says how to read them, and the integration guide's section
  7.7 who shows them genuinely.
- `doc/measurements.md` and the integration guide say what both readings showed on phones: a service's
  taps and clicks counted on Android 10 and Android 16, a finger's touches and a keyboard's presses not;
  a TestFlight build's code stored encrypted on iOS 27 and an app installed outside the App Store in the
  clear on iOS 15.8. The guide also says that a build from the App Store or TestFlight never compares its
  main executable, so `app_complete` is false there on every phone.
- The iOS collector is version 9; the Android collector is version 12.

## 0.1.9

- Android: every scan carries `app_host`, whether another app runs yours inside its own: where Android says
  your app's package file and data are, whether its process runs under your app's own user ID, which other
  apps Android names for that user ID, which other apps' libraries the processes your app starts are made
  to load first, and which other apps' code is in its memory. `doc/measurements.md` says how to read it.
- Android: `debug_state` says whether the runtime's debugger thread runs in your app (`jdwp_thread`).
- Android: `other_access` names the app that handles calls (`call_app`).
- Android: a command that exits with an error is not a reading: `root_shell` and `system_properties` say
  why they could not read, rather than taking what the command printed as the answer.
- Android: `emulator` also reads the processor and what the device is (`form_factor`, `cpu_vendor`,
  `cpu_implementers`, `cpu_model`, `hypervisor`, `abis`, `machine`). On a phone or tablet, an x86
  processor, a hypervisor or Apple's cores count as reasons (`cpu`, `hypervisor`, `abi`), whatever the
  build values say; on a Chromebook, a PC, a car, a TV or a watch they do not.
- The Android collector is version 11.

## 0.1.8

- The example's steps start the Python sample backend in Python 3.11 or later, with its packages in a
  virtual environment of its own (`.venv`), as the sample backends' README does.
- The Python sample backend stops quietly on Ctrl+C.

## 0.1.7

- The wording of the documents and the changelog. Nothing the plugin does changed.

## 0.1.6

- `doc/integration_guide.md`, section 7.2: how a runtime that compiles code as the app runs shows itself
  in `exec_mappings` — it maps more as more of the app is used, in blocks of one
  size — so a release is recorded over whole sessions, not at a cold start, and a size is read against
  the runtime's block.
- `runtime_maps`, `instrumentation_threads` and iOS `dyld_images` leave the app's own folders, package name
  and main executable out of what they read as names.
- Android: `root_shell` keeps the shell's error stream out of `su_path`.
- Android: a step-up signature that fails after the person approved answers the app, whatever failed. A
  location permission request is answered when its activity goes for good.
- A step-up key the phone lost and a re-enrolment made again leaves approvals waiting until the backend
  takes it, like a key replaced.
- A TLS failure is an `ApiException`, as every call that got no answer is; so is a backend's answer that
  lacks a field the plugin needs (`invalid_backend_answer`).
- The Python sample backend answers a malformed request with a refusal.
- `doc/measurements.md`: `installer_package` is left out or null when no installer is named; every SDK
  sends its report in the same format.

## 0.1.5

- Android: every failure says what failed beneath it. A native call's `NativeKeyException` message ends
  with `[cause: …]` — each failure beneath it, its kind and its words, down to the keystore's own
  answer, and from Android 13 the keystore's numeric code and whether it deems the failure transient,
  wherever Android passes the keystore's exception on (it drops it from a permanently invalidated key's
  lookup).
  Before, a message carried one level of cause at most (on Android 9 a failed key lookup read only
  "Failed to obtain information about key", the keystore's answer lost) and several carried none — short
  of the release review's item 4, which asked to keep "the original cause chain and available error
  codes". A probe's `error` and each `unread` reason carry the same, within the contract's 240 and 160
  characters; those that named only the failure's kind (the installer, a Frida port, a command) now
  say its words too.
- Android: a step-up signature that failed before its prompt, for a reason other than the key, answers
  `NATIVE_STEPUP_ERROR` with its causes, as every other channel does, instead of Flutter's generic error.
- Android: `network` puts a listing of the interfaces that failed — whole, or for one interface — in
  `unread` as `interfaces`, where an empty or short list used to read as "no such interface".
- The release review's other items, checked again at every place they apply:
  - Android (collector 10): the `app` region of the code comparison is the app's own — the APKs it was
    installed from, by their exact paths, and the libraries the SDK names. It took every mapping ending
    in `.apk`, so another package's code the app loads (the WebView's, a Play services module's) counted
    as the app's. The app's own executable files mapped outside the region — a library another plugin
    extracted, the app's Java and Kotlin compiled by Android — are counted in the new
    `app_outside_count` and named in `app_outside_files`, so the report says what the region leaves out.
  - iOS (collector 8): an image is compared only with the build that is running. An app updated while
    it ran — TrollStore installs over a running app — compared the old code in memory with the new
    file and reported many bytes changed that nobody changed; such an image is now skipped with its
    `__text` bytes, named with why, and `app_complete` is false.
  - iOS: a framework stored as a universal file — the form Flutter builds `App.framework` in, kept where
    nothing thins it, as in an ad hoc or enterprise install — is compared through its arm64 image. It
    was read from the file's start, where the universal header is, so every byte compared would have
    been the wrong one.
  - iOS: an image dyld counts but gives no name or header for (one unloading as the list is read) is no
    longer dropped: it counts as an app image not read in `code_integrity`, and in `unread` as
    `image_names` in `dyld_images`.
  - Android: an Accessibility service the system did not describe is counted in `unread`, no longer
    dropped — it used to read as a service hiding from the Accessibility manager.
  - Both platforms: `local_addresses` says `truncated` when the phone had more than the 32 addresses a
    list holds.
  - iOS: making and deleting a key run one at a time in the process, whichever Flutter engine asks, as
    on Android since 0.1.4.
- Android 9 and 10: a step-up approval that waits for the system's passcode screen can no longer hold
  every later one at `STEPUP_BUSY`. When the screen fails to open, the approval fails with its causes
  and nothing waits; when the activity that asked is gone for good, the approval ends as
  `STEPUP_CANCELLED`, as for a replaced activity on newer Android. A configuration change still lets
  the recreated activity receive the answer.

## 0.1.4

- Android: a key is made only where the keystore, answering, holds none. `containsAlias` also answers
  "no such key" when the keystore cannot be reached — on Android 7 to 11 a binder failure, on 12 and
  later any keystore error — and `start()` then generated a new installation key over the old one (and
  a new step-up key over the one the backend holds), since generating replaces whatever the alias holds.
  Now a "no" counts only when the keystore answers: the plugin deletes an alias that never holds a key —
  a keystore that answers says "not found", one that cannot be reached fails — and asks again. When it
  cannot be reached, `start()` fails with the new `KEY_UNAVAILABLE`, making no key and sending nothing,
  and the step-up key answers `STEPUP_KEY_UNAVAILABLE`; a lookup that failed once and then answers finds
  the same key. Signing tells the two apart the same way: `KEY_NOT_FOUND` and `STEPUP_KEY_NOT_FOUND`
  only when the keystore says so.
- Android: deleting a key — `reset()`, a step-up re-enrolment — no longer skips a key a failed lookup
  did not report; it deletes, and fails with `KEY_DELETE_FAILED` when the key stays.
- Android: making and deleting a key run one at a time in the process, whichever Flutter engine asks;
  two first starts at once could each find no key, and the second generate over the first's.

## 0.1.3

- iOS (collector 7): an app image whose code the App Store encrypted on disk is no longer compared with
  its file — the file holds encrypted bytes and memory the decrypted ones, so a genuine App Store
  install would have differed in every encrypted byte. Such an image is skipped with its `__text`
  bytes and named in `app_images_not_compared`, so `app_complete` is false; builds stored in the clear
  are compared as before.
- Android (collector 9): the code comparison reads the memory map once and takes every region from that
  snapshot. It used to reopen the map for each library, and a failed reopen counted as "not loaded", so a
  region could read complete with a target unmeasured; a map that cannot be read now answers `checked`
  false with `reason` `maps_unreadable` (or `maps_empty`, `no_target_mapped`). And one comparison runs
  at a time in the process, whichever engine or thread asks: a comparison makes execute-only pages
  readable while it reads them, and two at once could read a page the other had just locked again.
- Android: the step-up key is deleted only when Android says it can never sign again
  (`KeyPermanentlyInvalidatedException`). A lookup that cannot establish whether it is usable — on
  Android 9 a binder error also reads as "no key entry", and a failed key-characteristics query surfaces
  as `UnrecoverableKeyException` — used to delete it too; the key is now kept and the approval fails with
  the new `STEPUP_KEY_UNAVAILABLE`, which an app may retry. `reenrolStepUp` replaces such a key, as it
  replaces an invalidated one.
- `reset()` and `close()` hold for every call: `signRequest` and `setAppPin` end with
  `InterruptedCallException` when the installation was reset meanwhile, never handing out a proof or an
  answer of the installation that is gone; every persistent write and key change — the step-up marker, a
  step-up key being made or replaced — is refused once a reset has begun and waited for when it began
  before, so none outlives the reset. A step-up key the keystore will not delete now fails `reset()`
  (`KEY_DELETE_FAILED`), the installation itself gone, instead of being passed over.
- `doc/measurements.md` bounds Android's `app` region plainly: the native code mapped from the APK and
  the libraries the SDK names beside it; a build that extracts its native libraries leaves those under
  other names outside it, and `app_complete` is complete over that selection, not over all of the app's
  code.
- `doc/measurements.md` is the same for every Necessary SDK: it says "the SDK" where it said "the
  plugin", and leaves what differs between SDKs — the collector versions, the Android and iOS versions,
  how an app turns on a personal measurement — to each SDK's README.
- `doc/measurements.md` says what the status `ok` means: measured, never "all clear" — the example
  app's badge already says *measured*. The report's value stays `ok`.
- The measurements and the integration guide, checked against the code: `root_shell` tries `command -v
  su`, then `which su`; Android's `app` region is what is mapped from the APK plus the libraries the SDK
  names beside it; the iOS jailbreak paths are listed in full; the guide cites `RULES.md` sections 2
  and 7, and `RULES.md` says `ok` means measured.

## 0.1.2

- The product is named Necessary: the package's description, the README, the integration guide and the
  measurement contract's titles say "Necessary" or "device integrity" where they said "device trust".
  No change to the code, the API (the class is still `DeviceTrust`), the report or the contract's rules;
  the schema's `$id` stays as it was.

## 0.1.1

- iOS: the collector, now version 6, sends the memory page size with `device`, and asks screen capture
  of the screen showing the app: with no window of the app's in the foreground, `recording` is left out
  and `recording_status` says `unavailable`, as on Android.
- `doc/measurements.md`: every measurement the plugin sends, field by field.
- The README, like the example's, says how to install the example app, test it step by step, and watch
  each measurement change one at a time.
- The README opens with links to the integration guide, the measurements and the measurement contract;
  it and the guide explain the contract folder's name, `android-8-ios-5`: the lowest collector versions
  the contract accepts, not the Android and iOS versions.

## 0.1.0

- First release: an installation key the plugin never exports (Android Keystore, StrongBox where the
  phone has it; the Secure Enclave on iOS; a software key where the secure hardware declines, and
  `key_security` reports where, as the phone says), registration and proof of possession, a signed proof
  on every request, signed scans answering the measurement contract (report format 1, Android
  collector 8, iOS collector 5), a scan made for one request, and, when turned on, step-up approval
  with a second key and the app PIN.
- Sample backends in Python, TypeScript and C#, and the integration guide they are written from.
- A call that `reset()` or `close()` ends while it runs throws `InterruptedCallException` and keeps
  nothing; step-up waits for `reenrolStepUp` (`STEPUP_REENROL_PENDING`) whenever your backend does not
  hold the phone's step-up key.
- Needs Flutter 3.44 and Dart 3.12 or later: the Android build uses the Kotlin Gradle plugin's
  `kotlin.compilerOptions`, which Flutter supports from 3.44 (AGP 9, built-in Kotlin off). The example
  app needs Flutter 3.47.
