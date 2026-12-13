// Compile-only: the integration's hooks and permission wrapper fit the SDK's own types.
// Run by CI after `npm install --no-save --omit=optional @anthropic-ai/claude-agent-sdk`.
import type { CanUseTool, Options } from "@anthropic-ai/claude-agent-sdk";
import { KizariHooks } from "../../src/integrations/claude-agent-sdk.ts";

const kz = new KizariHooks();
declare const mine: CanUseTool;
export const options: Options = {
  hooks: kz.hooks(),
  canUseTool: kz.permissions(mine, { approver: "policy:refunds" }),
};
export const wrapped: CanUseTool = kz.permissions(mine, { approver: "human:ops@example.com" });
type ToolHooks = Required<Pick<NonNullable<Options["hooks"]>, "PreToolUse" | "PostToolUse" | "PostToolUseFailure">>;
export const named: ToolHooks = kz.hooks("mcp__shop__.*");
