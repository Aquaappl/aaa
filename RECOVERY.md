# Device project recovery

The original working source was stored under a temporary OpenCode directory and is currently missing. Do not overwrite `SBHost_sim`: it is a different, older project.

Preserved locally in `recovery/`:
- `SBHost.app`: built device app copied from Xcode DerivedData.
- `main.o`: compiled device object file.
- `opencode-history.db`: consistent SQLite backup of OpenCode history. Contains private conversation data; do not publish.
- `session-parts.jsonl`: recovered session records.
- `source-history/`: 304 successful edit diffs and file read records associated with the missing project.

Source restoration is not yet complete. Reconstruct the original source from the recorded reads and successful diffs, validate against later reads, and compile before claiming recovery. Keep the installed device app intact during recovery.
