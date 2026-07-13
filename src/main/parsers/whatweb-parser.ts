import { ParsedAsset, ToolOutput } from './index';

export function parseWhatWebOutput(raw: string): ToolOutput {
  const assets: ParsedAsset[] = [];

  // Parse tech stack
  const techRegex = /\[\]\s*(\w+)\[(.+?)\]/gm;
  let match;
  while ((match = techRegex.exec(raw)) !== null) {
    const tech = match[1];
    const value = match[2];

    assets.push({
      type: 'tech',
      value: `${tech}: ${value}`,
      source: 'whatweb',
      metadata: { tech, version: value }
    });
  }

  // Parse plugins/technologies
  const pluginRegex = /\[\*\]\s*(.+)/gm;
  while ((match = pluginRegex.exec(raw)) !== null) {
    assets.push({
      type: 'tech',
      value: match[1].trim(),
      source: 'whatweb',
      metadata: { category: 'plugin' }
    });
  }

  return {
    tool: 'whatweb',
    raw,
    findings: [],
    assets,
    summary: `Identified ${assets.length} technologies and plugins`
  };
}
