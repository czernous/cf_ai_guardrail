import { mkdir } from "node:fs/promises";

await mkdir("dist/web", { recursive: true });
const result = await Bun.build({
  entrypoints: ["web/app.ts"],
  target: "browser",
  outdir: "dist/web",
  sourcemap: "none",
});
if (!result.success) {
  for (const error of result.logs) console.error(error);
  process.exit(1);
}
for (const file of ["index.html", "style.css"]) {
  await Bun.write(`dist/web/${file}`, Bun.file(`web/${file}`));
}
