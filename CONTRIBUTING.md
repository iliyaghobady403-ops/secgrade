# Contributing to secgrade

Thanks for helping make secgrade better! 🎉

## Development setup

~~~bash
git clone https://github.com/iliyaghobady403-ops/secgrade.git
cd secgrade
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
~~~

The runtime has **zero third-party dependencies** — please keep it that way. `pytest` is only a dev dependency.

## Adding a rule

1. Add the rule metadata (id, severity, summary, remediation).
2. Implement the check and keep it deterministic (no network in unit tests).
3. Add a positive **and** a negative test case in `tests/`.
4. If it is user-visible, add a sample to `examples/` and regenerate the demo with `./tools/make_assets.sh`.

## Pull requests

- One logical change per PR, with tests.
- Run `pytest -q` and `secgrade --help` before pushing.
- Be kind in reviews. By contributing you agree your work is released under the MIT license.
