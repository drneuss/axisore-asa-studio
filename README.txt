AXISORE SEALED ARCHIVE 2.0.1 — standalone ASA formats 1 and 2

Install: extract this enclosing directory separately from your old application.
Run Axisore_ASA_Install.bat, then Axisore_ASA_Launch.bat. Repair uses the same
installer. Python 3.12/3.13/3.14 x64 with Tk and pip is required. The established
installer retains cryptography wheels, package copies and installation logs.
No added dependency for parity. To reuse an existing private ASA runtime and
wheel cache, copy the old dependencies and downloads folders into the NEW
application directory BEFORE installation (do not replace existing files).
Existing application remains intact; rollback means launch the retained 1.0.0
application again. ASA v1 cannot open v2, so keep the v2 reader for v2 archives.

New v2 archive: choose name and password, export recovery key from Tools.
Choose redundancy (default 25%, meaning 2 parity shards per 8 data shards).
Append files/folder, optionally fill logical date, centre, tags and comments,
plus arbitrary JSON. Each file occurrence is independent. Corrupt files are
accepted as raw bytes. Normal appends include retained incomplete ranges.
No Delete or overwrite. Browse quickly uses backward offsets/indexes; search
matches metadata without processing all file contents. Verify fully reads and
checks all frames; partial files are visible here. Select records, extract to
an independent destination. Explicit recovery can return partial fragments.
Tools: append index checkpoint, export raw gap bytes, create/check trusted
external checkpoint, export recovery key, export ledger or rebuild a NEW
Banknote event database. Existing Banknote Recorder v0.2.5 continues writing
ASA v1; this utility reads those archives without alteration. No automatic
Banknote migration or update supplied in this package.

CLI examples (from this directory):
  Run_ASA.bat --archive D:\archive.asa --catalog
  Run_ASA.bat --archive D:\archive.asa --verify
  Run_ASA.bat --archive D:\archive.asa --append D:\sample.bin --parity 2
  Run_ASA.bat --archive D:\archive.asa --extract RECORD_ID --output D:\copy.bin
  Run_ASA.bat --archive D:\archive.asa --export-gaps D:\new_gap_directory
  Run_ASA.bat --archive D:\archive.asa --checkpoint D:\new.checkpoint
Use --key with an existing raw 32-byte or wrapped key for archive reading;
otherwise password prompt. --new creates v2, --index appends an index.
--allow-partial and --allow-broken-chain enable explicit recovery extraction.
For automated key-based examples see tests/reference/README.txt.

Architecture: AES-256-GCM, scrypt, domain-separated HKDF, HMAC, SHA256, zlib,
1 MiB independently encrypted chunks, systematic RS erasure recovery, dual
global header and redundant per-frame descriptor, encrypted metadata, four
backward offsets for frames and completions, index records every 32 files.
Recovery uses separate files; no physical repair. Checkpoint mismatch blocks
writes, including automatic gap recording. Archive v1 reader and previous
release preserved under retired/. Four versioned v2 specifications provided.

Limitations: parity percentages apply to stored padded ciphertext shards, not
original plaintext. Base64 framing and duplicated metadata add more overhead.
Uncompressed input may have ~33% base64 overhead before parity. Full verification,
normal append preflight, external checkpoint hashing and extraction still
scan significant portions or all of the archive; quick catalog avoids reading
file payloads, but very large multi-terabyte workloads not benchmarked. GUI
search is in-memory metadata filtering, not a persistent external DB index.
Cancellation during v2 append is between chunks, during extraction between
files; full verification not immediately cancellable. No native drag-and-drop,
preview, independent GUI preference persistence or automatic source snapshotting.
No automatic v1-to-v2 migration, native Windows run or physical power-loss test.
Pip may manage and clean its own temporary internal files; downloaded wheels
are retained. Source files being changed concurrently are not a frozen snapshot.
Independent security audit not performed. Key loss or total physical media
loss is not solved by parity. Use independent backups and WORM media as needed.
See documentation/Acceptance_Review_v2.txt for release limitations.

2.0.1 audit update (same ASA format version 2): explicit logical-record links,
forward metadata browser and automatic reverse traversal fallback, configurable
1..32 file index interval, empty manual index checkpoints, expanded raw damage
export, record type field and strict rejection of unknown chunk encodings.
See documentation/ASA_Format_v2_Revision_2.0.1.txt and
Proposal_Implementation_Audit_2.0.1.txt. 34 tests passed; original 2.0.0 reader
also verified a new 2.0.1 reference archive and checkpoint. Existing archives
require no conversion. The old 2.0.0 distribution is preserved under retired.
