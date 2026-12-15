# packet-lens

Reads a pcap or pcapng capture and sums up what is in it: protocols, top talkers, flows with TCP reassembly, TLS server names and DNS. One small Rust binary, with no Wireshark or libpcap.

![Pixel art: a magnifying glass over packets on a wire shows their layers, beside a chart of top talkers](https://raw.githubusercontent.com/varunswaika/packet-lens/main/docs/banner.png)

## Install

```sh
cargo binstall packet-lens-cli   # a release binary for Linux, macOS or Windows
cargo install packet-lens-cli    # or build it
```

Binaries are also on the [releases page](https://github.com/varunswaika/packet-lens/releases). The library is the `packet-lens` crate.

## Use

```sh
packet-lens capture.pcapng          # text report
packet-lens capture.pcapng -n 25    # longer lists
packet-lens capture.pcapng --json   # the full report
```

A cut or damaged file gives what could be read and where it stopped.

The same code runs in [a web page](https://varunswaika.github.io/packet-lens/) where the file never leaves the browser.

## Speed

hyperfine on a GitHub ubuntu-24.04 runner, 28 November 2026 (`make bench`, or the Bench workflow):

| Run | Mean |
|---|---|
| `packet-lens --version` (start-up) | 0.48 ms |
| a 2 kB capture | 0.57 ms |
| a 100 MB capture, about 1.1 million packets | 453 ms (220 MB/s) |

The 100 MB capture repeats the test captures with new ports, so each copy is new flows.

## Build and test

You need Rust with the `wasm32-unknown-unknown` target, Node 24 and Python 3.

```sh
make build    # target/release/packet-lens
make check    # builds the wasm module, then runs the Rust and web tests
make lint     # rustfmt, clippy, Biome and ruff
make dev      # the web page at http://localhost:8000
```

CI also compares the report with tshark on the test captures.

Status: [STATUS.md](https://github.com/varunswaika/packet-lens/blob/main/STATUS.md). Releases: [CHANGELOG.md](https://github.com/varunswaika/packet-lens/blob/main/CHANGELOG.md). MIT licence.
