<p align="center">
  <img src="image.png" alt="Nunchi" width="240" />
</p>

<h3 align="center">Nunchi SDK</h3>

<p align="center">
  modular blockchain framework adding financial primitives to commonware-based chains
</p>

<p align="center">
  <a href="https://docs.nunchi.trade"><strong>Docs</strong></a> &nbsp;&bull;&nbsp;
  <a href="https://discord.gg/nunchi"><strong>Discord</strong></a> &nbsp;&bull;&nbsp;
  <a href="https://x.com/nunchi"><strong>X</strong></a>
</p>

<p align="center">
  <a href="https://app.codecov.io/gh/nunchi-labs/sdk">
    <img src="https://codecov.io/gh/nunchi-labs/sdk/graph/badge.svg" alt="Codecov" />
  </a>
  <a href="./LICENSE-MIT">
    <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" />
  </a>
  <a href="./LICENSE-APACHE">
    <img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="Apache 2.0 License" />
  </a>
</p>

---


# What this is
The Nunchi SDK is an easy-to-use modular blockchain framework offering financial primitives for commonware-based chains. The core of the framework can be found in the [`nunchi-coins`](coins/) crate

A chain built with the Nunchi SDK adopts our coin and account model, dkg resharing, and bridging setup. The SDK is handcrafted for the requirements of specialized low-latency finance.

## Modules

This repository will contain modules for building public and private blockchains, as well as sequencer systems / rollups. 

### Blockchain Basics

* [`nunchi-coins`](coins/) - defines what a coin and account are
* [`nunchi-common`](common/) - core abstractions for addresses, state db, and runtime
* [`nunchi-crypto`](crypto/) - core primitives/wrappers around commonware cryptographic primitives
* [`nunchi-rpc`](rpc/) - core abstractions for modular RPC
* [`nunchi-dkg`](dkg/) - contains dkg resharing ceremony logic and a consensus engine orchestator
* [`nunchi-bridge`](bridge/) - bridges state roots from other chains, to verify against
* [`nunchi-mempool`](mempool/) - simple p2p mempool
* [`nunchi-oracle`](oracle/) - ingests namespaced, arbitrary data for interpretation by other modules 
* [`nunchi-access-control`](access-control/) - optional scope ownership and role membership for permissioned modules
* `nunchi-chat` - allows humans or agents to publish to permanent on-chain public conversations
* `nunchi-factory` - wrapper of coins for mass issuance 

### Network Infrastructure 

* [`nunchi-authority`](authority/) - provides a proof of authority setup for a chain
* `nunchi-pos` - provides a proof of stake security setup for a chain

* [`nunchi-narae`](narae/) - local devnet runner
* [`nunchi-chain`](chain/) - runtime primitives for generated nunchi chains.

### Financial Primitives

* `nunchi-margin` - user has BTC + nunchi and doesn't want to sell, and deposits BTC+nunchi and gets a stablecoin.  Could be backed by other coins, not just btc and nunchi. 
* `nunchi-securities` - Non-synthetic perps contracts (delivery of tokenized stock)
* `nunchi-vaults` - a module for running vaults composed of many types of capital, traded by an authorised offchain party
* [`nunchi-clob`](clob/) - used on the global chain, provides liquidity between local chain tokens
* `nunchi-derivatives` - ingests a price feed and creates derivatives products
* `nunchi-stablecoin` - a wrapper of coins special for the needs of stablecoins

### Chain Examples

* [`coins-chain`](examples/coins/chain) - default PoA chain
* [`bridge-chain`](examples/bridge-chain) - two chains bridging consensus certificates
* [`custom-module`](examples/custom-module) - starter template for creating a custom nunchi module
* [`wallet-extension`](examples/wallet-extension) - Manifest V3 Chrome browser wallet with WASM crypto

## Commonware compatibility

This workspace pins `commonware-*` crates to **2026.11.0**.

When upgrading nodes:

* Do not run mixed commonware versions in the same peer set (marshal coding / ZODA shards and other wire formats are not interchangeable).
* Commonware 2026.11.0 replaces QMDB's `-merkle-journal` and `-merkle-metadata` partitions with a `-frontier` pruning-boundary partition. Unpruned nodes rebuild the in-memory Merkle tree from `-log-journal` on startup, while nodes that already pruned their log on 2026.10.0 must clear storage and state-sync from peers.
* Mid-sync glue metadata from v2026.7.0 cannot resume after upgrading to newer releases; clear or re-sync any node that crashed mid state-sync before the bump.
* Fresh joining nodes can enable peer QMDB state sync with `state_sync = true`. Nunchi's resolver preserves Commonware's standard wire layout while decoding variable-value operations with the chain-wide 512 KiB value bound.

## Nunchi SDK MCP

[`mcp/`](mcp/) is the SDK's MCP server. It is a TypeScript Cloudflare Worker (the Commonware MCP server architecture: Durable Object sessions, D1 full-text search, a scheduled indexer) retargeted at this repository. It is not a Cargo workspace member. `cargo build` does not compile it. Node.js 22 is required.

Build, run, and index:

```bash
just mcp-build
just mcp
just mcp-index
```

`just mcp-build` runs `npm ci` and `npm run build` in `mcp/`. `just mcp` applies the local D1 migration and runs `npm run dev` on `http://127.0.0.1:8787`. `just mcp-index` asks that server to index the working tree (`HEAD`) and every git tag. Run it from a second terminal after the server is up, and again after the tree changes.

Cursor ([`.cursor/mcp.json`](.cursor/mcp.json)) and Claude Code ([`.mcp.json`](.mcp.json)) use that URL under the name `nunchi-sdk`. Start `just mcp` first. Tools default to `HEAD`. Pass `version` set to a git tag to read that tag instead.

`get_file`, `search_code`, `list_versions`, `list_crates`, `get_crate_readme`, `get_overview`, and `list_files` read this index. Paths look like `coins/src/lib.rs`. Crate names look like `nunchi-coins`.

Chain queries and transaction building stay on the node's JSON-RPC API (narae's default base port is 8545). Details are in [`mcp/README.md`](mcp/README.md).

## License

This repository is dual-licensed under both the [Apache 2.0](./LICENSE-APACHE) and [MIT](./LICENSE-MIT) licenses. You may choose either license when employing this code.
