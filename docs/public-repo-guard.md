# Public repository guard

Candidate source, AWS workflow modules and command scripts, private lab guides,
and Studio sessions belong in the local AES-GCM
SQLite store. The repository guard inspects the **Git index**, the bytes a
commit would publish. It rejects private path shapes and candidate identifier
patterns embedded in otherwise generic files. The public loader reads
authenticated source from the vault without materializing it in the checkout.

Run `python3 public_repo_guard.py` before a commit. Install the repository's
local commit and push hooks with `git config core.hooksPath .githooks`. The
push hook examines changed blobs in every outgoing commit, including a
candidate later removed in another commit. The build workflow runs the same
index guard before packaging artifacts. Branch
protection should require that workflow to pass before merging to the public
branch.

The staged `.public-paths.sha256` file contains hashes of approved public
relative paths, without publishing private filenames. A new file is rejected
until its public path is deliberately registered there. The guard also rejects
private path shapes and candidate identifiers in approved files.

Ignore rules protect new untracked files. They do not remove files already in
the index. Removing a tracked entry from the index while keeping its local
copy requires `git rm --cached -- <path>`; review the migration and backup
before doing that. Rewritten local history must be checked across all refs;
published remote history requires a coordinated force push. Existing clones,
forks, caches, and previously downloaded copies cannot be recalled.
