import { visit } from "jsonc-parser";
import {
  isAlias,
  isMap,
  isScalar,
  isSeq,
  parseDocument,
  type Node,
} from "yaml";
import {
  exactKeys,
  LIMITS,
  order,
  record,
  type Snapshot,
  utf8,
} from "./contracts";

export class InputError extends Error {}

export function parseSnapshot(input: unknown): Snapshot {
  if (
    !record(input) ||
    !exactKeys(input, ["schemaVersion", "files"]) ||
    input.schemaVersion !== 1 ||
    !Array.isArray(input.files) ||
    input.files.length > LIMITS.files
  ) {
    throw new InputError(
      "Expected snapshot schemaVersion 1 with at most 24 files.",
    );
  }
  let bytes = 0;
  const paths = new Set<string>();
  const files = input.files.map((file: unknown) => {
    if (
      !record(file) ||
      !exactKeys(file, ["path", "text"]) ||
      typeof file.path !== "string" ||
      typeof file.text !== "string"
    ) {
      throw new InputError("Each file requires a path and text.");
    }
    const { path, text } = file;
    if (
      !path.isWellFormed() ||
      !text.isWellFormed() ||
      utf8.encode(path).length > LIMITS.pathBytes ||
      path !== path.normalize("NFC") ||
      path !== path.trim() ||
      /[\\:\p{Cc}\p{Cf}]/u.test(path) ||
      path
        .split("/")
        .some(
          (part) =>
            !part || part !== part.trim() || part === "." || part === "..",
        )
    ) {
      throw new InputError(
        "File paths must be canonical, relative and free of control characters. Text must be valid Unicode.",
      );
    }
    if (paths.has(path)) throw new InputError("File paths must be unique.");
    paths.add(path);
    const size = utf8.encode(text).length;
    bytes += size;
    if (size > LIMITS.fileBytes || bytes > LIMITS.snapshotBytes) {
      throw new InputError(
        "Snapshot exceeds the 16 KiB file or 96 KiB aggregate limit.",
      );
    }
    return { path, text };
  });
  return {
    schemaVersion: 1,
    files: files.sort((a, b) => order(a.path, b.path)),
  };
}

export function strictJson(text: string): unknown {
  const scopes: (Set<string> | null)[] = [];
  let nodes = 0;
  function count() {
    if (++nodes > LIMITS.nodes || scopes.length > LIMITS.depth)
      throw new InputError("JSON structure exceeds limits.");
  }
  visit(
    text,
    {
      onObjectBegin: () => {
        scopes.push(new Set());
        count();
      },
      onArrayBegin: () => {
        scopes.push(null);
        count();
      },
      onObjectEnd: () => {
        scopes.pop();
      },
      onArrayEnd: () => {
        scopes.pop();
      },
      onLiteralValue: count,
      onObjectProperty: (name) => {
        count();
        const keys = scopes.at(-1);
        if (keys?.has(name)) throw new InputError("Duplicate JSON key.");
        keys?.add(name);
      },
      onError: () => {
        throw new InputError("Invalid JSON syntax.");
      },
    },
    { disallowComments: true, allowTrailingComma: false },
  );
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new InputError("Invalid JSON syntax.");
  }
}

export function strictWorkflow(text: string): unknown {
  if (/^\uFEFF?%/mu.test(text))
    throw new InputError("YAML directives are unsupported.");
  const doc = parseDocument(text, {
    version: "1.2",
    strict: true,
    uniqueKeys: true,
    merge: false,
  });
  if (doc.errors.length || doc.warnings.length) {
    throw new InputError("Invalid or unsupported YAML document.");
  }
  let nodes = 0;
  function inspect(node: Node | null, depth: number) {
    if (++nodes > LIMITS.nodes || depth > LIMITS.depth)
      throw new InputError("YAML structure exceeds limits.");
    if (node === null) return;
    if (isAlias(node) || node.tag || node.anchor)
      throw new InputError("YAML aliases, anchors and tags are unsupported.");
    if (isSeq(node)) {
      for (const child of node.items) inspect(child as Node | null, depth + 1);
    }
    if (isMap(node)) {
      for (const { key, value } of node.items) {
        if (
          !isScalar(key) ||
          typeof key.value !== "string" ||
          key.value === "<<" ||
          !key.value.isWellFormed() ||
          utf8.encode(key.value).length > 120
        ) {
          throw new InputError(
            "YAML requires bounded string keys without merge syntax.",
          );
        }
        inspect(key, depth + 1);
        inspect(value as Node | null, depth + 1);
      }
    }
  }
  inspect(doc.contents, 0);
  return doc.toJS({ maxAliasCount: 0 });
}
