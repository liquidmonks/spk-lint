# Contributing to `spk-lint`

1. **Zero third-party dependencies**: Keep `spk-lint` 100% Python 3.10+ standard library so CI pipelines run in `<50ms` without virtualenvs.
2. **Run tests before submitting**:
   ```bash
   python3 -m unittest discover -s tests -v
   ```
3. **AI-assisted contributions**: Permitted when accompanied by unit tests and human line-by-line review.
