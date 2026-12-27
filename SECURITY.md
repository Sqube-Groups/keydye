# Security

## Report a hole

Please report it in private: **Security → Report a vulnerability** on GitHub, or hello@sqube.in. Don't open a public issue. You get an answer within 7 days. Only the newest version gets fixes.

A leak that keydye doesn't find is a normal bug. Please open an issue for it, with a small build that shows it and without real keys.

## What keydye protects against

keydye expects that the build may be hostile. Each line has a test that plays the attack.

| A bad build tries to | What happens |
| --- | --- |
| read keys from its variables | It gets fake ones, for every name you list and every variable that looks like a key |
| write instructions for later steps (`GITHUB_ENV`, `GITHUB_PATH` and others) | The names are hidden, the files are put back, and keydye fails |
| print commands for GitHub, or hide them in file names | They are switched off or cleaned |
| leave a program running that changes files later | On Linux everything it started is stopped before the search |
| fill the machine with a zip bomb | Unpacking stops at 4 GB, and the file is listed |
| crash the search with broken files | The file is listed as not checked |
| hide behind a link, a password or an unknown format | It is listed, and `--strict` makes it fail |
| take the place of Python's modules | Python runs isolated from the project (`-I`) |

## What it can't protect against

keydye and the build run on the same machine as the same user. That has limits:

- **Real keys in the same job can be found.** The build gets fake variables, but a hostile program can still look into the programs around it. keydye warns when a job holds real keys. Run it in a job without any.
- A program made to fool keydye can change its records or encrypt what it steals. `--watch` finds thieves that don't expect it.
- With `sudo`, which GitHub's machines allow, a build can do anything to its own machine.
- On macOS and Windows, a program that detaches itself can keep running after the search.

So use it as one layer: a job without real keys, `permissions: contents: read`, `persist-credentials: false`, and `pull_request`, never `pull_request_target`.

## How this project is protected

- Released versions can't be changed: tags are locked and releases are immutable.
- Commits and tags are signed. Every change to `main` needs the owner's approval.
- keydye uses only Python's standard library, so no other package can be used to attack it.
- Its own workflows use fixed versions, read-only permissions and no keys.

For the strictest use, name the full commit instead of the version: `uses: Sqube-Groups/keydye@<commit> # v0.1.0`. The commit is on the page of each release. The only official place is `github.com/Sqube-Groups/keydye`.
