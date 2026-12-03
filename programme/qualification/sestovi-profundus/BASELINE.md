# Sestovi Profundus — baseline contract

Source: Zeus main 59b87446f9f4c0baec88f9b7faa2c7412285992c, imported unchanged. Reference: Denzuve 13e23ecdb14da59d9ec204a69c5561d7a551e941, taox-core/cmake/XnuvaModulePins.cmake and programme/qualification/denzuve-profundus/T620-HANDOVER.md.

## Historical identity (source assertions; live verification pending)
- Main genesis: 000007a830306520fa2efc02258706ec6bac5514f6396b9313df676ac498e8ee
- Main network magic: 75 80 3c c0; P2P 22396; address prefixes 80/81; secret prefix 208.
- Testnet and regtest genesis: 00000197072768a59596da0ad6579421bc820ad3a2a8056647705812f3bb4fb0. Distinguish networks using full network identity, not genesis alone.
- Legacy mainnet last PoW block: 1000000; stake timestamp mask: 15. Preserve historical PoW/PoS validation including transaction timestamps, block signatures, stake modifiers, reward and target rules. Do not copy Denzuve's consensus or assume Bitcoin transaction serialization is compatible.

## Reuse
Use exact shared module revisions from the Denzuve reference, subject to native compatibility audit. Reuse independent tests only for matching revision/configuration. Inspect Aurzola fixes and Denzuve native adapters before transplant. Do not replace legacy PoS with a generic interface without historical replay equivalence. Forward RandomX, tail emission, staking and Quantum Shield require explicit activation parameters and native tests; none activated by this document.

## Gates
1. Inventory legacy serialization, consensus, wallet/database, staking and monetary rules; obtain real chain anchors.
2. Select modern foundation and implement historical compatibility before enabling forward rules.
3. Integrate shared modules, native mining, stake and wallet accounting; test historical replay, rejection, reorg and restart.
4. Deep identity/localisation and native Quantum Shield qualification; distinguish lab from production.
5. GitHub build and regression; freeze exact source and dependency pins.
6. Isolated T620 campaign after resource availability, actual network acceptance, wallet reconciliation, applicable treasury and 24–48h sustained operation. No live service replacement or release before mandatory gates pass.

Status: source migration complete; baseline documentation only. No build, native port or activation performed.
