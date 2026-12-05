import { failing, malformed, passing } from "../fixtures/snapshots";
import { evaluate } from "../src/domain/policy";

for (const [name, snapshot, expected] of [
  ["failing", failing, 1],
  ["passing", passing, 0],
  ["malformed", malformed, 2],
] as const) {
  const child = Bun.spawn(
    [process.execPath, "src/cli/main.ts", "--fixture", name],
    { stdout: "pipe" },
  );
  const [exit, output] = await Promise.all([
    child.exited,
    new Response(child.stdout).text(),
  ]);
  if (
    exit !== expected ||
    JSON.stringify(JSON.parse(output)) !==
      JSON.stringify(await evaluate(snapshot))
  ) {
    throw new Error(`${name}: unexpected exit or report mismatch`);
  }
  console.log(`${name}: exit ${exit}, canonical report matches kernel`);
}

const invalid = Bun.spawn(
  [process.execPath, "src/cli/main.ts", "--files", "../outside"],
  { stdout: "pipe", stderr: "pipe" },
);
const [exit, output, error] = await Promise.all([
  invalid.exited,
  new Response(invalid.stdout).text(),
  new Response(invalid.stderr).text(),
]);
if (exit !== 2 || output || !error.includes("canonical"))
  throw new Error("Invalid snapshot did not produce an input error.");
console.log("invalid traversal: exit 2, diagnostic only");
