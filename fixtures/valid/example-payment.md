# Example payment

The CLI test helper `verification_psbt_base64(60_000, 39_000)` in
[`cli.rs`](../../crates/psbt-guard-cli/tests/cli.rs) constructs this unsigned
fixture from a null outpoint, a synthetic input worth 100,000 satoshis and
two public testnet addresses. No wallet or private keys are involved.

[`examples/intent.toml`](../../examples/intent.toml) declares both outputs as
recipients and allows no change. The remaining 1,000 satoshis appear as
PG201. The CLI test checks that the saved bytes match the helper's output
and that verifying the pair exits successfully.
