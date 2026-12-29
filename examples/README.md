# Examples

- [`intent.toml`](intent.toml) — validated payment-intent manifest used by `verify`.
- [`example-payment.base64`](../fixtures/valid/example-payment.base64) — matching
  synthetic testnet payment. Its [fixture notes](../fixtures/valid/example-payment.md)
  describe how it was built.

## Compare a match and a mismatch

From the repository root, build once, then verify the same fixture twice.
The second command uses a temporary copy of the intent with the first
recipient's expected amount changed from 60,000 to 61,000 satoshis.

```sh
cargo build --workspace --locked
target/debug/psbt-guard verify fixtures/valid/example-payment.base64 --intent examples/intent.toml

sample_dir=$(mktemp -d)
sed 's/60_000/61_000/' examples/intent.toml > "$sample_dir/mismatch.toml"
target/debug/psbt-guard verify fixtures/valid/example-payment.base64 --intent "$sample_dir/mismatch.toml"
```

The first check reports the 1,000-satoshi fee and exits with code `0`.
The second reports `PG302` for the amount mismatch and exits with code `1`.
Run `target/debug/psbt-guard explain PG302` for the rule description.

## CLI usage

```bash
# Structural review only — no intent needed
psbt-guard inspect payment.psbt
psbt-guard inspect "cHNidP8B..."          # base64 accepted directly
cat payment.psbt | psbt-guard inspect -   # or via stdin

# Verify against declared intent
psbt-guard verify payment.psbt --intent intent.toml
psbt-guard verify payment.psbt --intent intent.toml --format json

# Look up a finding code from a report
psbt-guard explain PG301
```

`explain` accepts finding codes case-insensitively and returns exit code `2` for an
unknown code.

Exit codes: `0` no policy violations, `1` violations or critical findings,
`2` malformed input or operational error.
