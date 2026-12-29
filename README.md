# psbt-guard

**Offline, read-only PSBT intent verifier.** psbt-guard checks whether a Partially
Signed Bitcoin Transaction (PSBT, [BIP 174]) matches a payment intent you declare —
recipients, amounts, fee limits — and highlights conditions that deserve review
*before* you sign.

> **Status: MVP complete through milestone M3.** `inspect` reports structural findings PG101-PG105;
> `verify` validates TOML/JSON intent manifests and runs absolute-fee, recipient,
> amount, undeclared-output and fee-ceiling rules PG201 and PG301-PG304; `explain`
> provides the stable catalogue entry for every implemented code. See
> [`PLAN.md`](PLAN.md).

## Why not just `decodepsbt`?

Bitcoin Core already decodes PSBTs structurally. psbt-guard answers a different
question: *"does this transaction do what I think it does?"* You declare intent in a
small manifest; the tool compares the PSBT against it and reports structured,
plain-language findings — unexpected recipients, amount mismatches, undeclared
outputs, excessive fees, non-standard sighashes, missing UTXO data.

## Safety boundaries

psbt-guard **never**:

- requests, loads, generates or stores private keys;
- signs a transaction;
- broadcasts a transaction;
- makes network requests.

It operates entirely on PSBT data, public wallet information and your declared intent.
Its verdict is **advisory review guidance — not a guarantee of safety**. A clean report
means none of its rules fired, nothing more.

## Try it with a sample payment

From the repository root with Rust 1.85 or newer, run the CLI against an
[unsigned test fixture](fixtures/valid/example-payment.md) and its
[payment intent](examples/intent.toml). No wallet is needed.

```bash
cargo run --locked -p psbt-guard-cli -- verify fixtures/valid/example-payment.base64 --intent examples/intent.toml
```

The sample declares both outputs as recipients. They total 99,000 satoshis
against a 100,000-satoshi input. The difference appears as an informational
finding and the command exits with code `0`.

```text
PG201 [Info] Absolute fee calculated
All funding UTXOs are present. The transaction pays an absolute fee of 1000 sat.
```

See [the examples](examples/README.md) for a mismatch that exits with code `1`.

## Usage

```bash
psbt-guard inspect <PSBT>                      # structural findings, no intent needed
psbt-guard verify <PSBT> --intent intent.toml  # verify against declared intent
psbt-guard explain PG301                       # explain a finding code
```

`<PSBT>` may be a file path, a base64 string, or `-` for stdin. Add `--format json`
to `inspect` or `verify` for deterministic machine-readable output. Intent manifests
are TOML (primary) or JSON selected by the `.json` extension — see
[`examples/intent.toml`](examples/intent.toml). Finding codes are case-insensitive
when passed to `explain`.

### M2 change-policy boundary

M2 can allow a declared *count* of outputs that are not recipients as change
candidates. It cannot prove those outputs return to your wallet. Keep
`max_change_outputs` as low as possible and independently review every output;
descriptor-based change ownership verification is planned for M4.

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Analysis completed with no policy violations |
| `1` | Policy violations or critical findings |
| `2` | Malformed input or operational error |

## Building

```bash
cargo build --workspace --locked
cargo test --workspace --locked
cargo run --locked -p psbt-guard-cli -- --help
```

The locked dependencies require Rust 1.85 or newer. CI tests the workspace on
1.85.0 and stable. The workspace contains `psbt-guard-core` (reusable analysis
library, no I/O) and `psbt-guard-cli` (the `psbt-guard` binary).

> **macOS/Homebrew note**: if `cargo`/`rustc` are "not found", Rust was likely installed
> via `brew install rustup` (keg-only). Run
> `export PATH="/opt/homebrew/opt/rustup/bin:$PATH"` (and consider adding it to your
> shell profile) before building.

## Documentation

- [`PLAN.md`](PLAN.md) — problem statement, architecture, milestones
- [`docs/architecture.md`](docs/architecture.md) — library boundaries and report ordering
- [`docs/rule-catalogue.md`](docs/rule-catalogue.md) — stable finding codes
- [`docs/threat-model.md`](docs/threat-model.md) — what it does and doesn't defend against
- [`docs/learning-journal.md`](docs/learning-journal.md) — Rust/Bitcoin concepts log

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this work shall be dual-licensed as above, without additional terms.

[BIP 174]: https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki
