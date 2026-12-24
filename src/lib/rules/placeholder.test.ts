import { describe, expect, it } from "vitest";
import { isPlaceholderValue } from "./placeholder";

describe("isPlaceholderValue", () => {
  it.each([
    "${MCP_URL}",
    "${env:MCP_URL}",
    "${input:server-url}",
    "$MCP_URL",
    "%MCP_URL%",
    "{{MCP_URL}}",
    "  ${MCP_URL}  ",
  ])("treats %s as a placeholder", (value) => {
    expect(isPlaceholderValue(value)).toBe(true);
  });

  it.each([
    "",
    "https://mcp.example.com/mcp",
    "${MCP_URL}/mcp",
    "prefix-${MCP_URL}",
    "%MCP URL%",
    "{{MCP_URL}",
    "/etc/ssl/ca.pem",
  ])("does not treat %s as a placeholder", (value) => {
    expect(isPlaceholderValue(value)).toBe(false);
  });
});
