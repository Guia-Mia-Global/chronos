import { buildModule } from "@nomicfoundation/hardhat-ignition/modules";
import { QUICKNET, oracleArgs } from "@guiamia/chronos-core";

/**
 * Deploys the GMG Chronos protocol core: BeaconOracle + ChronosRegistry.
 *
 *   npx hardhat ignition deploy ignition/modules/Chronos.ts --network sepolia
 *
 * The oracle is bound to one beacon network. This module uses quicknet; to anchor
 * to your own committee, pass its parameters to `oracleArgs(network)` instead.
 *
 * Parameters (ignition/parameters.json):
 *   ChronosModule.clockFallback: true on chains WITHOUT the EIP-2537 precompiles
 *   (pre-Prague). Then `isRoundReached` also trusts block.timestamp.
 */
export default buildModule("ChronosModule", (m) => {
  const clockFallback = m.getParameter("clockFallback", false);
  const [chainHash, genesisTime, period, publicKey] = oracleArgs(QUICKNET);
  const oracle = m.contract("BeaconOracle", [chainHash, genesisTime, period, publicKey, clockFallback]);
  const registry = m.contract("ChronosRegistry", [oracle]);
  return { oracle, registry };
});
