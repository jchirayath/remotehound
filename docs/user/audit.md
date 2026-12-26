# Audit log

The audit log records every change and every privileged read: sign-ins, enrollments, connections, edits, deletions, setting changes and debug actions. Each record is chained to the previous one with a hash, so records cannot be altered or removed without detection. The `audit-verify` job checks the chain every day.

## Reading a record

- **Time**: when it happened.
- **Event**: what happened, such as `session.open` or `device.delete`.
- **Outcome**: *success*, *failure* (allowed but it did not work) or *denied* (not permitted).
- **User**: who did it, with their role at the time. *system* means a background job.
- **Resource**: the affected object's ID.
- **IP address**: where the request came from.

Expand a row to see its details. Select its request ID to open the matching [log records](/docs/logs).

## Filtering and exporting

Filter by **Event** name and **Outcome**. **Download CSV** gets the full filtered log from the server. The grid's **CSV** and **JSON** buttons export only the rows loaded on screen.

Audit events are kept for the period set in [Settings](/docs/settings) (365 days by default). Only Admins can read the audit log.

## Details that become a hash

A few details are kept readable only for a while, then the retention job replaces them with a keyed hash that starts with `hmac:`:

- the email address of a refused sign-in by someone who is not a RemoteHound user: after **30 days**;
- the name of a file moved in a remote session (`session.file_transfer`): after **90 days**.

The same address or name always gives the same hash, so you can still see that two records are about the same one, but not read it. A user's own address is never hashed. Replacing a detail does not break the hash chain: the chain covers the hash from the start, and `audit-verify` checks that a detail not yet replaced still matches it. The server's log lines show only the hash, from the start.

## File transfers

Every file uploaded to or downloaded from a device inside a remote session (drag and drop, the file browser of an RDP drive or SFTP) is recorded as `session.file_transfer`: the direction, the file name, the person, the device and the session. A download also records its size. An upload is recorded when it starts and again when it ends, with how many bytes were sent; a small file that goes in one piece has a single record. The file name is the one the browser gave; RemoteHound cannot check it against the file itself. One record covers at most 10 minutes of a long upload, so a big file may show several records with their totals.
