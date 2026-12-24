/**
 * Placeholder styles MCP clients use to fill a value in at runtime:
 * ${VAR} and ${env:VAR}, $VAR, %VAR% (Windows) and {{VAR}} (templates).
 * A value that is only a placeholder is not written into the config, so rules
 * should not treat it as a fixed URL, path or setting.
 */
const WHOLE_PLACEHOLDER =
  /^(?:\$\{[^}]+\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|\{\{[^}]+\}\})$/;

/** True when the whole value (ignoring surrounding spaces) is one placeholder. */
export function isPlaceholderValue(value: string): boolean {
  return WHOLE_PLACEHOLDER.test(value.trim());
}
