# Live Drive restore acceptance test

Use a disposable Google account, a test YubiKey with a PIN and `hmac-secret`,
and isolated, empty app profiles. Never delete a real vault or reset a key.
Use signed builds of the same revision with [Drive registration](oauth.md)
and the same [direct security-key mode](ctap2.md) on both devices. Check that
both platforms can see files created by the other with `drive.file` access.
A second registration on the same key invalidates this test.

Run these commands from the checkout on an independent verification machine.
Use a new fixture directory and empty export folders for every run. Copy only
the specified synthetic inputs to the apps. Copy plaintext exports back to the
verification machine, keeping the original vault filenames.

1. Run `python3 scripts/drive_drill.py create inputs`. On A choose **Create
   with one security key**. Leave recovery and backup enrollment off. Lock,
   unlock with the primary key, then add `original.txt` and `unchanged.bin`.
2. Connect Google Drive and start two-way sync. Use **Sync now** until the
   app reports **Sync checked**. Record the vault ID privately. Lock A and
   take it offline. A successful sync message alone cannot prove restoration.
3. Install on B with no app data. **Find vaults on Google Drive**, authorize
   the same account, and select the matching ID. Cancel the key prompt once;
   verify no files open. Retry with the original YubiKey, without pairing or
   copying any vault files. Export both files to `from-b` and run
   `python3 scripts/drive_drill.py original inputs from-b`.
4. On B use **Replace contents** on `original.txt` with `edited.txt`.
   Reconnect Drive. One replacement out of two files triggers bulk review.
   Check the change, verify the current version and start two-way sync.
   Choose **Approve this version and sync all history** for that version only.
   If ordinary sync pauses for review, unlock and complete these steps.
   Sync until checked. Lock B and take it offline.
   Reconnect A, unlock and sync until the incoming change is visible. Export
   both files to `from-a`; run `python3 scripts/drive_drill.py edited inputs from-a`.
5. Simulate loss by powering off both devices. Use a fresh installation on C
   or a clean, isolated OS profile with no restored app data, saved grant,
   checkpoint, cached objects or local vault. Repeat discovery and unlock
   using only Drive and the same key. Disconnect the network, lock and reopen
   offline. Export both files to `restored` and run
   `python3 scripts/drive_drill.py edited inputs restored`.

Fail the run on any unexpected authorization, conflict, partial unlock,
missing file or failed comparison. Repeat with the platform roles reversed.
Record build SHA, OS versions, transport, elapsed times, cancellation result
and all three comparison results. Omit account, vault and credential IDs,
PINs, tokens and personal paths. Remove only disposable exports and test data
when finished. The script checks bytes; the operator must verify isolation,
real credential use and the actual Drive transfers.
