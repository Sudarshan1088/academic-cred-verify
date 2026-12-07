// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {CredentialRegistry} from "../src/CredentialRegistry.sol";
import {MockSafeMultiSig} from "../src/mocks/MockSafeMultiSig.sol";

/**
 * @title DeployAmoy
 * @notice Deploys CredentialRegistry bound to SAFE_MULTISIG_ADDRESS (Polygon Amoy or Anvil).
 *         If LOCAL_DEV=true and SAFE_MULTISIG_ADDRESS is unset, also deploys a 3-of-5 MockSafeMultiSig.
 */
contract DeployAmoy is Script {
    function run() external {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        bool localDev = vm.envOr("LOCAL_DEV", false);
        address safeMultisig = vm.envOr("SAFE_MULTISIG_ADDRESS", address(0));

        vm.startBroadcast(deployerPrivateKey);

        if (safeMultisig == address(0)) {
            require(localDev, "SAFE_MULTISIG_ADDRESS must be set for non-local deployments");
            address[] memory defaultSigners = new address[](5);
            // Anvil default accounts #0..#4
            defaultSigners[0] = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;
            defaultSigners[1] = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
            defaultSigners[2] = 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC;
            defaultSigners[3] = 0x90F79bf6EB2c4f870365E785982E1f101E93b906;
            defaultSigners[4] = 0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65;

            MockSafeMultiSig mockSafe = new MockSafeMultiSig(defaultSigners, 3);
            safeMultisig = address(mockSafe);
            console2.log("MockSafeMultiSig deployed at:", safeMultisig);
        }

        CredentialRegistry registry = new CredentialRegistry(safeMultisig);
        vm.stopBroadcast();

        console2.log("CredentialRegistry deployed at:", address(registry));
        console2.log("Bound SAFE_MULTISIG:", registry.SAFE_MULTISIG());
        console2.log(
            "Export ABI command: jq .abi out/CredentialRegistry.sol/CredentialRegistry.json > ../backend/app/core/CredentialRegistry.abi.json"
        );
    }
}

