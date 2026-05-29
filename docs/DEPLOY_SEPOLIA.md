# GCIAttestationGate — Sepolia Testnet Deploy

## Prerequisites

- Scarb 2.x
- starkli (or sncast)
- Sepolia ETH (get from faucet: https://starknet-faucet.com/)

## Build

```bash
scarb build
```

## Declare

```bash
starkli declare target/dev/gci_starknet.contract_class.json \
  --url https://api.starknet-sepolia.rpc \
  --account ~/.starknet/account.json
```

## Deploy

```bash
starkli deploy \
  <CLASS_HASH> \
  --salt <SALT> \
  --url https://api.starknet-sepolia.rpc \
  --account ~/.starknet/account.json
```

## Verify on Sepolia

After deploy, update the contract address in the project README.

Use Starknet block explorer: https://sepolia.starkscan.co/

## Notes

- Contract is upgradeable via proxy pattern (future work)
- Sign verification requires off-chain ZK proof layer (future work)
- For mainnet, change `allowed-libfuncs-list.name = "all"` to `"audited"` in Scarb.toml