/**
 * Text for the model plus details for the harness, shared by every tool surface.
 * A failure throws instead: Pi records every returned value as a successful call.
 */
export interface ToolResult<Details> {
  content: Array<{ type: "text"; text: string }>;
  details: Details;
}

/**
 * Builds a result out of the lines an MCP client reads and the details a harness attaches.
 * @param lines - One fact per line
 * @param details - The same facts, structured
 * @returns {ToolResult<Details>} The result
 */
export function result<Details>(lines: readonly string[], details: Details): ToolResult<Details> {
  return { content: [{ type: "text", text: lines.join("\n") }], details };
}
