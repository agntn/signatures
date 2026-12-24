/* What only the command line adds to the shared tools: a verdict that says no fails the command. */

import type { TObject, ToolDefinition } from "@agntn/tools";
import {
  bip322VerifyTool,
  messageRecoverTool,
  messageVerifyTool,
  openpgpVerifyTool,
} from "./tools.ts";

/**
 * Exits with 1 on a no, so `&&` stops where `gpg --verify` would stop it. The answer still prints.
 * @param tool - The shared definition
 * @param holds - Tells a yes by the details of the answer
 * @returns {ToolDefinition<Input, Details>} The command that takes the tool's place
 */
function verdictCommand<Input extends TObject, Details>(
  tool: ToolDefinition<Input, Details>,
  holds: (details: Details) => boolean,
): ToolDefinition<Input, Details> {
  return {
    ...tool,
    async execute(input, context) {
      const answer = await tool.execute(input, context);
      if (!holds(answer.details)) process.exitCode = 1;
      return answer;
    },
  };
}

/** The commands whose answer is a yes or a no; `inconclusive` counts as a no. */
export const verdictCommands: readonly ToolDefinition[] = [
  verdictCommand(messageVerifyTool, ({ valid }) => valid),
  verdictCommand(messageRecoverTool, ({ matches }) => matches !== false),
  verdictCommand(bip322VerifyTool, ({ state }) => state === "valid"),
  verdictCommand(
    openpgpVerifyTool,
    ({ state, identity }) => state === "valid" && identity !== "mismatch",
  ),
];
