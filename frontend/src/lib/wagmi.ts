import { http, createConfig } from "wagmi";
import { foundry, polygonAmoy } from "wagmi/chains";

export const ACTIVE_CHAIN_ID = Number(process.env.NEXT_PUBLIC_CHAIN_ID || "31337");
export const RPC_URL = process.env.NEXT_PUBLIC_RPC_URL || "http://127.0.0.1:8545";
export const REGISTRY_ADDRESS = (process.env.NEXT_PUBLIC_REGISTRY_ADDRESS ||
  "0x0000000000000000000000000000000000000000") as `0x${string}`;
export const SAFE_ADDRESS = (process.env.NEXT_PUBLIC_SAFE_ADDRESS ||
  "0x0000000000000000000000000000000000000000") as `0x${string}`;

export const activeChain = ACTIVE_CHAIN_ID === 80002 ? polygonAmoy : foundry;

export const wagmiConfig = createConfig({
  chains: [foundry, polygonAmoy],
  transports: {
    [foundry.id]: http(ACTIVE_CHAIN_ID === 31337 ? RPC_URL : "http://127.0.0.1:8545"),
    [polygonAmoy.id]: http(
      ACTIVE_CHAIN_ID === 80002 ? RPC_URL : "https://rpc-amoy.polygon.technology/"
    ),
  },
});

export const CREDENTIAL_REGISTRY_ABI = [
  {
    type: "function",
    name: "verifyClaim",
    stateMutability: "view",
    inputs: [
      { name: "credentialId", type: "bytes32" },
      { name: "leaf", type: "bytes32" },
      { name: "proof", type: "bytes32[]" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
] as const;

