import { createPublicClient, http, type Address, type Hex } from "viem";
import { entryPoint07Address } from "viem/account-abstraction";
import { createSmartAccountClient } from "permissionless";
import { toSimpleSmartAccount } from "permissionless/accounts";
import { createPimlicoClient } from "permissionless/clients/pimlico";
import { activeChain, RPC_URL } from "./wagmi";

export interface SponsoredAccountStatus {
  smartAccountAddress: string;
  entryPoint: string;
  paymasterPolicy: string;
  sponsorshipActive: boolean;
  bundlerConfigured: boolean;
}

export function getSponsoredAccountStatus(smartAccountAddr?: string | null): SponsoredAccountStatus {
  const bundlerUrl = process.env.NEXT_PUBLIC_BUNDLER_URL || "";
  return {
    smartAccountAddress: smartAccountAddr || "0x0000000000000000000000000000000000000000",
    entryPoint: process.env.NEXT_PUBLIC_ENTRYPOINT_ADDRESS || entryPoint07Address,
    paymasterPolicy: "University Paymaster (Allowlist + 20 req/hr Redis guard)",
    sponsorshipActive: true,
    bundlerConfigured: Boolean(bundlerUrl),
  };
}

/**
 * Creates a live ERC-4337 SmartAccountClient backed by SimpleAccount + Pimlico Paymaster
 * when NEXT_PUBLIC_BUNDLER_URL is configured (Polygon Amoy or local Alto bundler).
 */
export async function buildLiveSmartAccountClient(ownerAccount: {
  address: Address;
  signMessage: (args: { message: string | { raw: Hex } }) => Promise<Hex>;
  signTypedData: (args: unknown) => Promise<Hex>;
  signTransaction: (args: unknown) => Promise<Hex>;
}) {
  const bundlerUrl = process.env.NEXT_PUBLIC_BUNDLER_URL;
  if (!bundlerUrl) {
    throw new Error("NEXT_PUBLIC_BUNDLER_URL is not configured; using backend counterfactual SCA mode.");
  }

  const publicClient = createPublicClient({
    chain: activeChain,
    transport: http(RPC_URL),
  });

  const pimlicoClient = createPimlicoClient({
    transport: http(bundlerUrl),
    entryPoint: {
      address: entryPoint07Address,
      version: "0.7",
    },
  });

  const simpleAccount = await toSimpleSmartAccount({
    client: publicClient,
    owner: ownerAccount as never,
    entryPoint: {
      address: entryPoint07Address,
      version: "0.7",
    },
  });

  return createSmartAccountClient({
    account: simpleAccount,
    chain: activeChain,
    bundlerTransport: http(bundlerUrl),
    paymaster: pimlicoClient,
    userOperation: {
      estimateFeesPerGas: async () => (await pimlicoClient.getUserOperationGasPrice()).fast,
    },
  });
}

