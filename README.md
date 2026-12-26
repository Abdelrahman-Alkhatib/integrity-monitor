# File integrity monitor (Baseline)

A file integrity monitoring tool that compares systems with a signed baseline, ranks changes by business impact and protects its own audit trail against tampering.

[Case study](https://abdelrahman-alkhatib-production.up.railway.app/project-integrity-monitor.html) | [Article](https://abdelrahman-alkhatib-production.up.railway.app/article-integrity-monitor.html)

![Baseline overview. Every file in the watched folder is a tile, with changed files outlined by severity.](docs/integrity-monitor-1.webp)

![Six changes ranked by severity beside a program whose content changed while its date was put back.](docs/integrity-monitor-2.webp)

*The date and the size are the same as before. The content is not.*

![Journal of events with a message that all entries fit together.](docs/integrity-monitor-3.webp)

*The journal shows if an entry was changed, moved or removed.*

## Problem statement

Intruders modify settings, plant scripts and edit logs, then restore timestamps to hide it. A monitor whose own records can be edited offers little protection.

## Objectives

- Detect added, modified, moved and deleted files.
- Rank each change by the role of the file.
- Allow expected activity, such as growing logs.
- Make tampering with the monitor’s records evident.

## Key features

- SHA-256 hashing with a repeat check when a file changes during reading
- Policy file that sets severity by location and file type
- Line-by-line comparison for text files
- Append-only checks for logs
- Approval workflow with recorded justification
- Signed baseline and chained audit journal

## Technical architecture

1. **Approve.** The present state of a folder is recorded and signed with a secret key.
2. **Compare.** Every file is hashed again and compared with the approved state.
3. **Rank.** The policy decides how serious a change is, and says why.
4. **Journal.** Each change is written once. Every entry is sealed and covers the one before it.
5. **Decide.** A person approves a change with a reason, or puts the file back.

**Built with:** Python, SHA-256, HMAC, TOML policy

## Installation and usage

Python 3.12 or newer. Nothing else has to be installed.

```
# Open the interface with a practice folder
python app.py

# Approve the present state of a folder
python app.py init FOLDER --store PLACE

# Compare the folder with the approved state
python app.py check FOLDER --store PLACE

# Check that the records were not altered
python app.py verify --store PLACE
```

On Windows, double-click `start.bat`. The interface opens at http://127.0.0.1:8106 and is not reachable from other machines. `demo/index.html` shows recorded results without running anything.

Run the tests with `python -m unittest discover -s tests`.

## Results and testing

Detects modified programs even when the original date and size have been restored. 24 automated tests.

### Practice environment

The interface creates a practice server folder and offers eight realistic changes, from a weakened setting to an edited log. The command line version monitors real folders.

### Protecting the audit trail

The baseline and journal are sealed with a secret key, and the baseline records the length of the journal, so removed entries are detected. The key should be stored on a separate drive. In validation, 3,113 file hashes matched the standard sha256sum utility.

## Scope and limitations

- It checks at intervals, so a file changed and restored between two checks is missed.
- File permissions are compared on Linux and macOS. Windows does not offer the same information.

## What I learned

- Timestamps and sizes are easy to forge. Cryptographic hashes are not.
- Security tools are targets too, so their records need protection.
- Alerting on routine activity leads to alert fatigue.

## Origin

A personal project. It was not made for a client, an employer or a course. All names, addresses and data in the examples are fictional.
