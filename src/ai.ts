/** Vercel AI SDK tools over the same definitions MCP, Pi, OMP and the CLI read. */

import { toAiTools, type AiTools } from "@agntn/tools/ai";
import { signaturesTools } from "./tools.ts";

/** Every signature tool under its MCP name. The two that sign ask first, unless `toolApproval` says otherwise. */
export const signaturesAiTools: AiTools<typeof signaturesTools> =
  /* @__PURE__ */ toAiTools(signaturesTools);
