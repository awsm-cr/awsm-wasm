# awsm-wasm

[![CI](https://github.com/awsm-cr/awsm-wasm/actions/workflows/ci.yml/badge.svg)](https://github.com/awsm-cr/awsm-wasm/actions/workflows/ci.yml)

WebAssembly 3.0 binary format (`.wasm`) reader, writer, decoder, and encoder for Crystal.

Part of the [`awsm-cr`](https://github.com/awsm-cr) ecosystem.

## Installation

```yaml
dependencies:
  awsm-wasm:
    github: awsm-cr/awsm-wasm
```

## Usage

```crystal
require "awsm-wasm"

bytes = File.read("module.wasm").to_slice
mod = Awsm::Binary::Parser.parse(bytes)
reencoded = Awsm::Binary::Encoder.encode(mod)
```

## License

MIT — see [LICENSE](LICENSE).
