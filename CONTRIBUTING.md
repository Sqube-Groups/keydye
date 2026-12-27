# Taking part

1. For a missed leak, open an issue with the smallest build that shows it. Never use a real key.
2. Keep keydye free of other packages. It has to stay small enough to read before you trust it.
3. Every fix needs a test that fails without it.

```bash
python3 -m unittest discover -s tests
KEYDYE_DOCKER_TEST=1 python3 -m unittest discover -s tests   # also with Docker
```

You may use AI tools. Say so in the pull request, and test the change yourself.
