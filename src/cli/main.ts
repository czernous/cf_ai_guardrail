import { fixtures } from "../../fixtures/snapshots";
import { LIMITS, own } from "../domain/contracts";
import { strictJson } from "../domain/parse";
import { evaluate, parseSnapshot } from "../domain/policy";

async function readText(path: string, bytes: number): Promise<string> {
  const file = Bun.file(path);
  // Slice bounds the read even if a file changes after the initial size check.
  const contents = await file.slice(0, bytes + 1).arrayBuffer();
  if (contents.byteLength > bytes)
    throw new Error("Input exceeds its byte budget.");
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
    contents,
  );
}

try {
  const [command, ...args] = Bun.argv.slice(2);
  let input: unknown;
  if (
    command === "--fixture" &&
    args.length === 1 &&
    args[0] &&
    own(fixtures, args[0])
  ) {
    input = fixtures[args[0] as keyof typeof fixtures];
  } else if (command === "--snapshot" && args.length === 1 && args[0]) {
    input = strictJson(await readText(args[0], LIMITS.bodyBytes));
  } else if (command === "--files" && args.length) {
    const { files } = parseSnapshot({
      schemaVersion: 1,
      files: args.map((path) => ({ path, text: "" })),
    });
    input = {
      schemaVersion: 1,
      files: await Promise.all(
        files.map(async ({ path }) => ({
          path,
          text: await readText(path, LIMITS.fileBytes),
        })),
      ),
    };
  } else {
    throw new Error(
      "Usage: bun run audit --fixture failing|passing|injection|malformed, --snapshot FILE, or --files PATH...",
    );
  }
  const audit = await evaluate(input);
  console.log(JSON.stringify(audit, null, 2));
  process.exitCode = audit.gate === "pass" ? 0 : audit.gate === "fail" ? 1 : 2;
} catch (error) {
  console.error(
    error instanceof Error ? error.message : "Audit input or execution failed.",
  );
  process.exitCode = 2;
}
