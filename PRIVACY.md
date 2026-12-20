# Privacy and data minimization

- No image files or chat logs belong in this repository, issues, releases,
  test evidence or CI logs. Fixtures are generated in memory from code.
- An image fingerprint is **linkable**: someone with a candidate image can
  compare it; perceptual matches can connect different encodings. Hashing does
  not anonymize a private photo or make its publication permissible.
- The bot's manual inbox is separate from this public registry. Only the fixed
  label, algorithm version, SHA-256, PDQ, quality, width and height are eligible
  for an explicit public report. No filename, EXIF, phone number, message ID,
  account partition, chat text, URL or media key is sent by the submitter CLI.
  GitHub adds public account and timing metadata of its own.
- Choose files individually. Do not submit victim-specific material even if
  the image was used in a scam. Prefer public, genuinely mass-distributed
  posters with an established permission basis. Store evidence only in an
  authorized location; close or delete private candidate files after review,
  ideally within 30 days. There is no automatic removal of operator-owned files.
- Querying the installed store is offline. WhatsApp attachment retrieval,
  operator-triggered GitHub submission, and manual/cron snapshot updates are
  distinct network operations. The normal bot's own WhatsApp storage and chat
  retention settings are not altered by this CLI.
- After a successful refresh, withdrawal removes the specified **records**.
  Withdrawing one SHA-256 covers only one encoding: another version can still
  match via PDQ. Request withdrawal of the asset for all its variants, or of
  the campaign for all its assets. Similar images outside that scope can still
  match. Withdrawal does **not** erase history, mirrors or downloaded copies.
  For an accidental disclosure use the private process in [SECURITY.md](SECURITY.md).
