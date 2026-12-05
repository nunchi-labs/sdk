/**
 * Utility functions for the Nunchi SDK MCP server.
 */

/**
 * Numeric pieces of a version or tag, ignoring a leading `v` and prerelease words.
 * `v2026.7.0-alpha.1` becomes [2026, 7, 0, 1].
 */
function versionKey(version: string): number[] {
  return version
    .replace(/^v/, "")
    .split(/[.-]/)
    .map((part) => {
      const match = part.match(/^\d+/);
      return match ? Number(match[0]) : -1;
    });
}

/**
 * Sort refs newest first. `HEAD` (the working checkout) stays first.
 * Tags compare as dotted numbers, so `v2026.9.0-alpha.1` sorts above `v2026.7.0-alpha.1`.
 */
export function sortVersionsDesc(versions: string[]): void {
  versions.sort((a, b) => {
    if (a === "HEAD") {
      return -1;
    }
    if (b === "HEAD") {
      return 1;
    }
    const partsA = versionKey(a);
    const partsB = versionKey(b);
    const length = Math.max(partsA.length, partsB.length);
    for (let i = 0; i < length; i++) {
      const left = partsA[i] ?? 0;
      const right = partsB[i] ?? 0;
      if (left !== right) {
        return right - left;
      }
    }
    return 0;
  });
}

/**
 * Get the language identifier for syntax highlighting based on file extension.
 */
export function getLanguage(path: string): string {
  if (path.endsWith(".rs")) {
    return "rust";
  }
  if (path.endsWith(".toml")) {
    return "toml";
  }
  if (path.endsWith(".md")) {
    return "markdown";
  }
  if (path.endsWith(".ts") || path.endsWith(".tsx")) {
    return "typescript";
  }
  if (path.endsWith(".js") || path.endsWith(".mjs")) {
    return "javascript";
  }
  if (path.endsWith(".json") || path.endsWith(".jsonc")) {
    return "json";
  }
  if (path.endsWith(".yml") || path.endsWith(".yaml")) {
    return "yaml";
  }
  if (path.endsWith(".sh")) {
    return "bash";
  }
  return "";
}

/**
 * Strip the `nunchi-` prefix from a crate name or path.
 * Package names use `nunchi-*` but directory paths do not (`nunchi-coins` lives in `coins/`).
 */
export function stripCratePrefix(name: string): string {
  return name.replace(/^nunchi-/, "");
}

/**
 * Validate a file path - no path traversal or absolute paths allowed.
 */
export function isValidPath(path: string): boolean {
  if (path.includes("..")) {
    return false;
  }
  if (path.startsWith("/")) {
    return false;
  }
  return true;
}

/**
 * Parse workspace member paths from a Cargo.toml content string.
 * Returns folder paths (e.g., "cryptography", "examples/chat"), not crate names.
 * Use parseCrateInfo to get the actual crate name from each member's Cargo.toml.
 */
export function parseWorkspaceMembers(cargoToml: string): string[] {
  const membersMatch = cargoToml.match(/members\s*=\s*\[([\s\S]*?)\]/);
  if (!membersMatch) {
    return [];
  }

  const membersBlock = membersMatch[1];
  const memberPaths: string[] = [];

  const pathMatches = membersBlock.matchAll(/"([^"]+)"/g);
  for (const match of pathMatches) {
    memberPaths.push(match[1]);
  }

  return memberPaths;
}

/**
 * Parse package name and description from a crate's Cargo.toml.
 * Only matches fields within the [package] section to avoid matching
 * fields in [dependencies] or other sections.
 */
export function parseCrateInfo(
  cargoToml: string,
  fallbackPath: string
): { name: string; description: string } {
  // Extract the [package] section (ends at next [...] section or EOF)
  const packageMatch = cargoToml.match(/\[package\]([\s\S]*?)(?=\n\[|$)/);
  const packageSection = packageMatch ? packageMatch[1] : "";

  const nameMatch = packageSection.match(/name\s*=\s*"([^"]+)"/);
  const name = nameMatch ? nameMatch[1] : fallbackPath;

  const descMatch = packageSection.match(/description\s*=\s*"([^"]+)"/);
  const description = descMatch ? descMatch[1] : "No description available";

  return { name, description };
}

/**
 * Represents a snippet of consecutive lines with content.
 */
export interface Snippet {
  start: number; // First line index (0-based)
  end: number; // One past last line index (exclusive)
  score: number; // Cumulative score of all lines
}

/**
 * Build snippets using a rolling window approach.
 * Creates a window centered on each line with a positive score,
 * allowing overlapping windows that will be filtered later.
 * Only stores metadata (line span + score), not the actual text.
 */
export function buildSnippets(lineScores: number[], windowSize: number = 7): Snippet[] {
  const snippets: Snippet[] = [];
  const halfWindow = Math.floor(windowSize / 2);
  const totalLines = lineScores.length;

  for (let lineNum = 0; lineNum < totalLines; lineNum++) {
    // Only create windows centered on lines with matches
    if (lineScores[lineNum] <= 0) {
      continue;
    }

    // Create window centered on this line
    const start = Math.max(0, lineNum - halfWindow);
    const end = Math.min(totalLines, lineNum + halfWindow + 1);

    // Calculate total score for this window
    let totalScore = 0;
    for (let i = start; i < end; i++) {
      totalScore += lineScores[i];
    }

    snippets.push({ start, end, score: totalScore });
  }

  return snippets;
}

/**
 * Check if a candidate snippet has majority overlap with a selected snippet.
 * Returns true if more than half of the candidate snippet's lines overlap
 * with the selected snippet.
 */
export function hasMajorityOverlap(
  candidateStart: number,
  candidateEnd: number,
  selectedStart: number,
  selectedEnd: number
): boolean {
  const overlapStart = Math.max(candidateStart, selectedStart);
  const overlapEnd = Math.min(candidateEnd, selectedEnd);
  const overlapCount = Math.max(0, overlapEnd - overlapStart);
  const candidateSize = candidateEnd - candidateStart;
  return overlapCount > candidateSize / 2;
}

/**
 * Select top snippets while filtering out those with majority overlap.
 * Skips snippets with a score of 0.
 */
export function selectTopSnippets(
  snippets: Snippet[],
  maxSnippets: number
): Array<{ start: number; end: number }> {
  // Sort by score descending, filter out zero-score snippets
  const sorted = [...snippets].filter((s) => s.score > 0).sort((a, b) => b.score - a.score);

  const selected: Array<{ start: number; end: number }> = [];

  for (const snippet of sorted) {
    if (selected.length >= maxSnippets) {
      break;
    }

    const { start, end } = snippet;

    // Check for majority overlap with already selected snippets
    let hasOverlap = false;
    for (const sel of selected) {
      if (hasMajorityOverlap(start, end, sel.start, sel.end)) {
        hasOverlap = true;
        break;
      }
    }

    if (!hasOverlap) {
      selected.push({ start, end });
    }
  }

  return selected;
}

/**
 * Format a snippet as a string with line numbers.
 * Line numbers are 0-indexed to match formatWithLineNumbers.
 */
export function formatSnippet(lines: string[], start: number, end: number): string {
  return lines
    .slice(start, end)
    .map((l, idx) => `${start + idx}: ${l}`)
    .join("\n");
}

/**
 * Format file content with line numbers.
 * Line numbers are 0-indexed to match search_code output.
 * If startLine/endLine are provided, only that range is returned.
 */
export function formatWithLineNumbers(
  content: string,
  startLine?: number,
  endLine?: number
): string {
  const lines = content.split("\n");

  // Determine range (0-indexed, inclusive)
  const start = startLine !== undefined ? Math.max(0, startLine) : 0;
  const end = endLine !== undefined ? Math.min(lines.length - 1, endLine) : lines.length - 1;

  // Validate range
  if (start > end || start >= lines.length) {
    return "";
  }

  // Extract and format lines (inclusive range)
  return lines
    .slice(start, end + 1)
    .map((line, idx) => `${start + idx}: ${line}`)
    .join("\n");
}

/**
 * Unique top-level directory names among indexed paths, sorted ascending.
 * Paths with no `/` are files at the repository root and are omitted.
 */
export function topLevelDirectories(files: string[]): string[] {
  const dirs = new Set<string>();
  for (const file of files) {
    const slash = file.indexOf("/");
    if (slash === -1) {
      continue;
    }
    dirs.add(file.slice(0, slash));
  }
  return [...dirs].sort();
}

/**
 * Build a file tree string from a list of file paths.
 * Groups files by directory and formats as an indented tree.
 */
export function buildFileTree(files: string[], prefix: string): string {
  // Remove prefix and organize into tree
  const tree: Map<string, string[]> = new Map();

  for (const file of files) {
    const relative = file.slice(prefix.length);
    const parts = relative.split("/");
    const dir = parts.length > 1 ? parts.slice(0, -1).join("/") : ".";
    const filename = parts[parts.length - 1];

    if (!tree.has(dir)) {
      tree.set(dir, []);
    }
    tree.get(dir)!.push(filename);
  }

  // Build output
  const lines: string[] = [];
  const sortedDirs = [...tree.keys()].sort();

  for (const dir of sortedDirs) {
    if (dir !== ".") {
      lines.push(`${dir}/`);
    }
    const filesInDir = tree.get(dir)!.sort();
    for (const file of filesInDir) {
      if (dir === ".") {
        lines.push(file);
      } else {
        lines.push(`  ${file}`);
      }
    }
  }

  return lines.join("\n");
}

export const MAX_QUERY_LENGTH = 256;
export const MAX_QUERY_WORDS = 16;

// Git tags may contain slashes (`release/1.0`). Reject traversal, leading dashes,
// empty segments, and characters git itself refuses in a ref name.
export function isSafeRef(ref: string): boolean {
  if (ref.length === 0 || ref.length >= 200 || ref.includes("..")) {
    return false;
  }
  return /^[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/.test(ref);
}

/**
 * Only allow non-browser clients (no Origin header) or local browser origins
 * to talk to the local MCP HTTP endpoint.
 */
export function isAllowedMcpOrigin(origin: string | null): boolean {
  if (origin === null) {
    return true;
  }
  try {
    const parsed = new URL(origin);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false;
    }
    return (
      parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "localhost" ||
      parsed.hostname === "[::1]" ||
      parsed.hostname === "::1"
    );
  } catch {
    return false;
  }
}

/**
 * Build a safe FTS5 query and snippet matcher for substring or word search.
 * Word tokens are always quoted so FTS5 operators (OR/AND/NOT/NEAR) and column
 * prefixes cannot be injected.
 */
export function buildFTSQuery(
  query: string,
  mode: "substring" | "word"
): { ftsQuery: string | null; snippetMatcher: (line: string) => number } {
  const trimmed = query.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_QUERY_LENGTH) {
    return { ftsQuery: null, snippetMatcher: () => 0 };
  }

  if (mode === "substring") {
    if (trimmed.length < 3) {
      return { ftsQuery: null, snippetMatcher: () => 0 };
    }
    const escaped = trimmed.replace(/"/g, '""');
    const queryLower = trimmed.toLowerCase();
    return {
      ftsQuery: `"${escaped}"`,
      snippetMatcher: (line) => {
        let count = 0;
        let idx = 0;
        while ((idx = line.indexOf(queryLower, idx)) !== -1) {
          count++;
          idx += queryLower.length;
        }
        return count;
      },
    };
  }

  const escaped = trimmed.replace(/["()*:^-]/g, " ").trim();
  const words = escaped
    .split(/\s+/)
    .filter((w) => w.length > 0)
    .slice(0, MAX_QUERY_WORDS);
  if (words.length === 0) {
    return { ftsQuery: null, snippetMatcher: () => 0 };
  }
  const ftsQuery = words.map((w) => `"${w.replace(/"/g, '""')}"*`).join(" ");
  const wordsLower = words.map((w) => w.toLowerCase());
  return {
    ftsQuery,
    snippetMatcher: (line) => {
      let count = 0;
      for (const word of wordsLower) {
        let idx = 0;
        while ((idx = line.indexOf(word, idx)) !== -1) {
          count++;
          idx += word.length;
        }
      }
      return count;
    },
  };
}
