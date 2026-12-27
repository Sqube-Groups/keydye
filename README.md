# keydye

**Find out where your build leaks keys, before it leaks a real one.**

Plumbers put dye in the water to see where a pipe leaks. keydye does the same with your build: it runs it with fake keys, then looks for them in everything that comes out.

```console
$ keydye --secret SHOP_DB_PASSWORD -- npm run build
Built dist/app.js

keydye
  LEAK  SHOP_DB_PASSWORD comes out as it is in dist/app.js, line 1
  1 problem, 2 files searched, 1 fake key
```

The source code of this build has no key in it, so a scan of the source finds nothing. The key only gets in while building.

## Why not only a secret scanner?

Secret scanners look for text that looks like a key. That works well for known kinds of keys, and you should keep using one. But a database password can look like anything.

keydye made the key itself, so it knows exactly what to look for. It doesn't have to guess:

- it finds passwords and other keys without a known shape
- it finds a key that was reversed, cut, or written as base64, base32, hex, UTF-16 or character codes
- it looks into zip, tar, gzip, bzip2 and xz files, also in each other, such as `.whl`, `.jar`, `.apk` and `.tgz`
- it looks into Docker images, with all layers and the history, where build arguments stay readable
- it needs no real key, so it can also check pull requests from strangers

## Works with every language

keydye only starts your build command, so it doesn't matter what is behind it.

| Your project | `run` |
| --- | --- |
| JavaScript, TypeScript | `npm run build` |
| Java, Kotlin, Android | `mvn package` or `./gradlew build` |
| Go | `go build ./...` |
| Rust | `cargo build --release` |
| .NET | `dotnet publish` |
| Python | `python -m build` |
| Docker | `docker build -t shop .` and `images: shop` |

Every change to keydye is tested with real builds in C, .NET, Go, Java, JavaScript, PHP, Python, Ruby and Rust, each once clean and once with a leak.

## Use it on GitHub

```yaml
name: Build
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  keydye:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: {persist-credentials: false}
      - run: npm ci
      - uses: Sqube-Groups/keydye@v0.1.0
        with:
          run: npm run build
          secrets: |
            SHOP_DB_PASSWORD
            PAYMENT_KEY
          public: |
            VITE_SITE_ID

  deploy:
    needs: keydye # without this line, a leak would not stop the deploy
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    steps:
      - run: echo "build with the real keys and publish"
```

`secrets` takes names, never values. **Don't give the keydye job real keys**, and don't use `pull_request_target` for it.

**To stop a leak and not only see it:**

1. Let every job that publishes something wait with `needs: keydye`.
2. Make `keydye` a required check: **Settings → Rules → Rulesets**, then **Require status checks to pass**. Now nobody can merge a leak.

## Get told about it

When keydye finds something, the workflow fails. GitHub then sends a message to the person who started it, if their [notifications for Actions](https://docs.github.com/en/actions/concepts/workflows-and-actions/notifications-for-workflow-runs) are on. The page of the run shows what was found.

keydye can also open alerts in the **Security** tab, where the alerts of Dependabot are. Each key gets one alert. It closes by itself when the leak is gone. Add `sarif` and a second job:

```yaml
      # in the keydye job
      - uses: Sqube-Groups/keydye@v0.1.0
        with:
          run: npm run build
          secrets: SHOP_DB_PASSWORD
          sarif: keydye.sarif
      - uses: actions/upload-artifact@v7
        if: always()
        with: {name: keydye, path: keydye.sarif, if-no-files-found: ignore}

  alert:
    needs: keydye
    if: always() && github.event_name == 'push'
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/download-artifact@v8
        id: file
        continue-on-error: true # there is no file when the build itself failed
        with: {name: keydye}
      - uses: github/codeql-action/upload-sarif@v4
        if: steps.file.outcome == 'success'
        with: {sarif_file: keydye.sarif, category: keydye}
```

It is a job of its own on purpose: the job that runs your build must not hold a token that can write. Private repositories need GitHub Code Security for this tab. The failed check works everywhere.

## Use it on your computer

You need Python 3.9 or newer. keydye uses no other packages.

```bash
pipx install git+https://github.com/Sqube-Groups/keydye@v0.1.0
keydye --env-file .env.example -- npm run build
```

| Option | What it does |
| --- | --- |
| `--secret NAME` | A key your build uses. `--secret 'DATABASE_URL=postgres://app:{dye}@db/shop'` gives it a shape |
| `--env-file FILE` | Takes the names from a file such as `.env.example`, not the values |
| `--public NAME` | A value that everybody may see |
| `--out PATH` | Searches only this file or folder. Default: everything the build changed |
| `--ignore PATTERN` | Leaves out these paths. `node_modules`, `.venv`, `venv` and `.git/objects` are always left out |
| `--image IMAGE` | Also searches this Docker image |
| `--watch` | Also looks for thieves, see below |
| `--allow-host HOST` | With `--watch`: stops when the build contacts anything else |
| `--keep NAME` | Gives the build the real value of this variable |
| `--sarif FILE` | Writes the problems for the alerts on GitHub |
| `--timeout MINUTES`, `--json FILE`, `--quiet` | As they say |

Variables that already exist and have a name like `..._TOKEN`, `..._KEY` or `..._PASSWORD` also get a fake value. Your build never sees the real ones, unless you ask with `--keep`.

It ends with 0 when nothing came out, 1 when there is a problem, and 2 when the build failed or something could not start.

## Look for thieves

Some attacks hide in a package and steal keys while it is installed or built. On Linux, `--watch` shows what the build does. To check an install, use your install command as the build, for example `npm ci`.

```console
$ keydye --secret SHOP_DB_PASSWORD --watch --allow-host registry.npmjs.org -- ./examples/thief.sh

keydye
  LEAK  SHOP_DB_PASSWORD comes out as base64 in cache.bin (unpacked), line 1
  STOP  cat opened ~/.aws/credentials
  STOP  curl contacted 1.1.1.1
```

The build gets a home folder with fake key files for AWS, SSH, Git, GitHub, Google Cloud and Kubernetes. A normal build has no reason to open them, so that is a clear sign. It also stops when a program reads the memory or the variables of another program, which is how keys were stolen from GitHub runners in the past.

It needs `strace` and makes the build slower.

## What it can't do

- **It is not a sandbox.** `--watch` tells you about a thief after the build, it doesn't hold them back. A bad build still runs on your machine. Try code you don't trust only on a throwaway machine, such as a GitHub runner without keys.
- It doesn't find a key that was encrypted, hashed or changed in a way it doesn't know.
- It doesn't look into encrypted network traffic. With `--watch` you see whom a build contacts, not what it sends.
- A bad build that knows keydye can hide from it. It runs as the same user.
- Only the key files named above are swapped, and only with `--watch`. Other files, such as `~/.npmrc`, stay readable for the build.
- `sudo` doesn't work inside a build with `--watch`.
- If your project folder has a real `.env` file, your build may read it. Use a fresh checkout.
- Files packed with zstd, Brotli, 7-Zip, RAR or LZ4 can't be opened. keydye lists them, so you know.
- A build that checks its keys online fails with fake ones. Use `--keep` only for values that are no secret.
- No result means "nothing found", not "safe".

## Similar tools

- [Gitleaks](https://github.com/gitleaks/gitleaks) and [TruffleHog](https://github.com/trufflesecurity/trufflehog) find keys with a known shape in code and history. Use one of them too.
- [bundle-secret-guard](https://github.com/MrLouisWright/bundle-secret-guard) looks for such keys in built websites.
- [ci-canary-tokens](https://github.com/Iceman2050/ci-canary-tokens) puts fake keys among your real ones and looks for them in logs.
- [depdiff](https://github.com/dhruvbhagia0104-cpu/dep-behavior-diff) compares what two versions of a Python package do, in a sandbox.

keydye runs your own build with fake keys and follows them into everything it makes.

## Take part

Found a leak that keydye misses? That is the most useful thing you can report. See [CONTRIBUTING.md](CONTRIBUTING.md). For security holes, see [SECURITY.md](SECURITY.md).

MIT licence. Made by [Sqube](https://sqube.in).
